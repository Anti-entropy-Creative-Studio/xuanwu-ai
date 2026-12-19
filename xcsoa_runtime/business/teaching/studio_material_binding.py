"""Host-approved material/source bindings over the original RuntimeSources.

No source acquisition, permissions, State writes or model calls. A hash pins
an approved representation; original authorization is checked on every read.
"""
from dataclasses import dataclass
import json

from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.tessera.tessera_source import StudentMaterialView
from xcsoa_runtime.tessera.tessera_source import StudentStructure
from xcsoa_runtime.tessera.tessera_source import SourcePurposeGate
from xcsoa_runtime.tessera.tessera_source import text_sha


@dataclass(frozen=True)
class SourceAnchor:
    source_ref: str
    message_ref: str
    source_version: int
    message_revision: int
    content_sha256: str

    def __post_init__(self):
        if (self.source_ref != 'chat-current' or type(self.message_ref) is not str
                or not 1 <= len(self.message_ref) <= 256
                or type(self.source_version) is not int or self.source_version < 1
                or type(self.message_revision) is not int or self.message_revision < 1
                or type(self.content_sha256) is not str or len(self.content_sha256) != 64
                or any(c not in '0123456789abcdef' for c in self.content_sha256)):
            raise ValueError('EXACT_CURRENT_CHAT_SOURCE_ANCHOR_REQUIRED')

    def as_dict(self):
        return {k: getattr(self, k) for k in self.__dataclass_fields__}

    @classmethod
    def from_dict(cls, value):
        if type(value) is not dict or set(value) != set(cls.__dataclass_fields__):
            raise ValueError('EXACT_SOURCE_ANCHOR_FIELDS_REQUIRED')
        return cls(**value)


def _scope(sources, ctx):
    sources.require(ctx, 'READ')
    return digest(list(sources.scope_key(ctx)))


def _json(text):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError('DUPLICATE_MATERIAL_FIELD')
            result[k] = v
        return result
    return json.loads(text, object_pairs_hook=pairs, parse_constant=lambda _:
        (_ for _ in ()).throw(ValueError('NONFINITE_MATERIAL_FIELD')))


@dataclass(frozen=True)
class LessonMaterialBinding:
    lesson_ref: str
    material_ref: str
    message_ref: str
    material_sha256: str
    student_view: StudentMaterialView
    source_anchor: SourceAnchor
    scope_sha256: str
    purpose: str
    audience_ref: str
    additional_dependencies_json: str

    def as_runtime_binding(self):
        """Configuration for the existing builder; does not register a source."""
        from xcsoa_runtime.business.teaching.p4_runtime_harness import LessonBinding
        return LessonBinding(self.lesson_ref, self.material_ref,
                             self.message_ref, self.material_sha256,
                             message_revision=self.source_anchor.message_revision)


class BoundMaterialReader:
    """Explicit locator + approved view, revalidated by original source owners."""
    def __init__(self, sources, binding):
        if type(binding) is not LessonMaterialBinding:
            raise ValueError('HOST_MATERIAL_BINDING_REQUIRED')
        self.sources = sources
        self.binding = binding

    def read_material(self, ctx, material_ref):
        b = self.binding
        if (_scope(self.sources, ctx) != b.scope_sha256 or ctx.purpose != b.purpose
                or ctx.audience_ref != b.audience_ref or material_ref != b.material_ref):
            raise ValueError('CURRENT_MATERIAL_SCOPE_REQUIRED')
        deps = json.loads(b.additional_dependencies_json)
        self.sources.validate_dependencies(ctx, [b.source_anchor.as_dict(), *deps])
        row = self.sources.read_message(ctx, 'chat-current', b.message_ref)
        if (row is None or row.get('archival_status') != 'STORED'
                or row.get('content_sha256') != b.source_anchor.content_sha256
                or row.get('message_revision') != b.source_anchor.message_revision
                or text_sha(row['content']) != b.source_anchor.content_sha256):
            raise ValueError('MATERIAL_SOURCE_CHANGED')
        m = _json(row['content'])
        if (type(m) is not dict or m.get('schema') != 'TUTOR_MATERIAL_V1'
                or m.get('lesson_ref') != b.lesson_ref or m.get('material_ref') != b.material_ref
                or digest(m) != b.material_sha256):
            raise ValueError('MATERIAL_BINDING_CHANGED')
        anchor = {k: row[k] for k in SourceAnchor.__dataclass_fields__}
        self.sources.validate_dependencies(ctx, [anchor, *deps])
        return dict(material=m, source_bindings=[anchor, *deps])

    def student_gate(self, *, public_messages=(), current_binding=None, student_structures=(), common_purpose=None):
        return SourcePurposeGate(self.sources, read_material=self.read_material,
            student_views=(self.binding.student_view,), public_messages=public_messages,
            current_binding=current_binding, student_structures=student_structures, common_purpose=common_purpose)


def bind_lesson_material(sources, ctx, *, message_ref, student_view,
                         feedback_anchors=(), state_anchors=()):
    """Host-only approval call; does not infer an approval from model content.

    Feedback/State dependencies remain whole original owner anchors. This binds
    their admissibility only, never grades feedback or establishes mastery.
    """
    if type(student_view) is not StudentMaterialView:
        raise ValueError('EXPLICIT_STUDENT_FIELD_APPROVAL_REQUIRED')
    if type(feedback_anchors) is not tuple or type(state_anchors) is not tuple:
        raise ValueError('EXPLICIT_OWNER_DEPENDENCY_TUPLES_REQUIRED')
    scope = _scope(sources, ctx)
    row = sources.read_message(ctx, 'chat-current', message_ref)
    if row is None or row.get('archival_status') != 'STORED':
        raise ValueError('MATERIAL_SOURCE_UNAVAILABLE')
    anchor = SourceAnchor.from_dict({k: row[k] for k in SourceAnchor.__dataclass_fields__})
    m = _json(row['content'])
    if (type(m) is not dict or m.get('schema') != 'TUTOR_MATERIAL_V1'
            or not all(type(m.get(k)) is str and m[k] for k in ('lesson_ref', 'material_ref'))
            or m['material_ref'] != student_view.material_ref
            or digest(m) != student_view.material_sha256):
        raise ValueError('APPROVED_MATERIAL_BINDING_REQUIRED')
    deps = [*feedback_anchors, *state_anchors]
    sources.validate_dependencies(ctx, [anchor.as_dict(), *deps])
    binding = LessonMaterialBinding(m['lesson_ref'], m['material_ref'], message_ref,
        digest(m), student_view, anchor, scope, ctx.purpose, ctx.audience_ref, canonical(deps))
    reader = BoundMaterialReader(sources, binding)
    # Reuse the original purpose gate to verify text/question approval now.
    reader.student_gate().student_material(ctx, binding.material_ref)
    return binding


@dataclass(frozen=True)
class CourseMaterialLocator:
    course_ref: str
    week_ref: str
    title: str
    binding: LessonMaterialBinding
    structure: StudentStructure | None = None

    def __post_init__(self):
        if (any(type(x) is not str or not 1 <= len(x) <= 128
                or any(ord(c) < 32 for c in x) for x in (self.course_ref,self.week_ref,self.title))
                or type(self.binding) is not LessonMaterialBinding
                or (self.structure is not None and type(self.structure) is not StudentStructure)):
            raise ValueError('EXPLICIT_HOST_COURSE_WEEK_LOCATOR_REQUIRED')


class CourseMaterialCatalog:
    """Bounded legal metadata; the model chooses course/week/version, not a regex.

    Locators and labels are explicit host configuration, never a curriculum scan.
    The original Tutor/Registry still owns actual episode/state transitions.
    """
    def __init__(self, sources, locators):
        if (type(locators) is not tuple or not 1 <= len(locators) <= 64
                or any(type(x) is not CourseMaterialLocator for x in locators)
                or len({x.binding.material_ref for x in locators}) != len(locators)):
            raise ValueError('BOUNDED_UNAMBIGUOUS_HOST_MATERIAL_CATALOG_REQUIRED')
        self.sources = sources; self.locators = locators

    def _read(self, ctx, locator):
        reader = BoundMaterialReader(self.sources, locator.binding)
        gate = reader.student_gate(student_structures=(() if locator.structure is None else (locator.structure,)))
        return gate.student_material(ctx, locator.binding.material_ref)

    def discover(self, ctx):
        self.sources.require(ctx, 'READ')
        rows = []; dependencies = []
        for item in self.locators:
            pack = self._read(ctx, item); b = item.binding
            rows.append(dict(course_ref=item.course_ref,week_ref=item.week_ref,title=item.title,
                lesson_ref=b.lesson_ref,material_ref=b.material_ref,material_sha256=b.material_sha256,
                source_bindings=pack['source_bindings'],
                structure_version=None if item.structure is None else item.structure.structure_version))
            dependencies.extend(pack['source_bindings'])
        self.sources.validate_dependencies(ctx,dependencies)
        return dict(status='FOUND',schema='STUDIO_APPROVED_MATERIAL_CATALOG_V1',materials=rows,
            coverage='EXPLICIT_HOST_APPROVED_LOCATORS_ONLY',_dependencies=dependencies,
            selection='MODEL_CHOICE_REQUIRED',permission_effect='NONE')

    def read(self, ctx, *, course_ref, week_ref, material_ref, material_sha256):
        self.sources.require(ctx, 'READ')
        matches=[x for x in self.locators if (x.course_ref,x.week_ref,x.binding.material_ref,
            x.binding.material_sha256)==(course_ref,week_ref,material_ref,material_sha256)]
        if len(matches)!=1:
            raise ValueError('APPROVED_COURSE_WEEK_VERSION_NOT_AVAILABLE')
        item=matches[0];pack=self._read(ctx,item)
        return dict(pack,course_ref=item.course_ref,week_ref=item.week_ref,
            structure=None if item.structure is None else asdict_structure(item.structure),
            _dependencies=pack['source_bindings'],permission_effect='NONE')


def asdict_structure(structure):
    from dataclasses import asdict
    return asdict(structure)


class CourseMaterialTutorAdapter:
    """Resolve an issued model-selected material into an original Tutor request.

    No Tutor call, artifact write, model call or state transition occurs here.
    Root may expose this only inside an explicitly model-selected READ handler,
    which forwards the returned three references to the existing Tutor owner.
    The original catalog -> tutor.read_context path remains legal and unchanged.
    """
    def __init__(self, owner):
        from xcsoa_runtime.business.teaching.p4_runtime_harness import ScopeSourcePorts
        if type(owner) is not ScopeSourcePorts:
            raise ValueError('ORIGINAL_SCOPE_SOURCE_PORTS_REQUIRED')
        self.owner = owner

    def _current(self, ctx, work):
        owner = self.owner; runtime = owner.runtime
        if runtime is None or runtime.sources is not owner.sources:
            raise ValueError('ORIGINAL_MATERIAL_RUNTIME_REQUIRED')
        owner.sources.require(ctx, 'READ')
        c = runtime.controller
        if (type(work) is not dict or c.works.get(work.get('id')) is not work
                or runtime.current_context(work['id']) != ctx or c.focus != work['id']
                or work['state'] not in ('NEW','READY') or work.get('input_pending')
                or c.tokens[work['id']].is_set()):
            raise ValueError('CURRENT_SELECTED_MATERIAL_WORK_REQUIRED')
        if (owner.studio is None or type(owner.studio.catalog) is not CourseMaterialCatalog
                or owner.studio.catalog.sources is not owner.sources
                or type(owner.source_view) is not SourcePurposeGate
                or owner.source_view.sources is not owner.sources
                or owner.tutor is None or owner.tutor.source_view is not owner.source_view):
            raise ValueError('ORIGINAL_CATALOG_TUTOR_STUDENT_VIEW_REQUIRED')
        return c

    def _observation(self, ctx, work, ref):
        c = self._current(ctx, work)
        observed = [ob for ob in work['observations'] if ob.get('observation_ref') == ref]
        if (len(observed) != 1 or observed[0].get('work_id') != work['id']
                or observed[0].get('revision') != work['revision']
                or observed[0].get('output_type') != 'StudentMaterial'):
            raise ValueError('CURRENT_SELECTED_MATERIAL_OBSERVATION_REQUIRED')
        ob = observed[0]
        fields = ('observation_ref','call_id','work_id','revision','output_type','result','assessment')
        if c.executor.validate_observation(ctx,work,ob,dependency=True) is not True:
            raise ValueError('STUDIO_MATERIAL_RESULT_NO_USE')
        original = c.executor.results.get(ref)
        if original is None or digest(original) != digest({k:ob[k] for k in fields}):
            raise ValueError('ORIGINAL_SELECTED_MATERIAL_RESULT_REQUIRED')
        issued = [r for r in c.journal.rows if r['kind'] == 'tool_result'
            and r.get('call_id') == ob['call_id'] and r.get('observation_ref') == ref
            and digest({k:r.get(k) for k in fields}) == digest(original)]
        call = c.executor.calls.get(ob['call_id'])
        dispatch = [r for r in c.journal.rows if r['kind'] == 'tool_dispatch'
            and r.get('call_id') == ob['call_id']]
        if (len(issued) != 1 or call is None or len(dispatch) != 1
                or any(dispatch[0].get(k) != v for k,v in call.items())
                or call.get('work_id') != work['id'] or call.get('revision') != work['revision']
                or c.directory.handlers.get(call.get('tool_ref')) != 'studio.material_read'):
            raise ValueError('ISSUED_SELECTED_MATERIAL_READ_REQUIRED')
        descriptor = c.directory.describe(ctx, call['tool_ref'])
        row = c.directory.registry.record(call['tool_ref'])
        c.directory.registry.authorize(ctx, row, 'invoke')
        if (work['schemas'].get(call['tool_ref']) != descriptor
                or any(call.get(k) != descriptor[k] for k in
                       ('definition_sha256','schema_sha256','handler_identity'))):
            raise ValueError('SELECTED_MATERIAL_TOOL_BINDING_CHANGED')
        self.owner.sources.validate_result(ctx, ob['result'])
        self.owner.source_view.validate_result(ctx, ob['result'])
        if ob['result'].get('status') not in ('FOUND','SOURCE_BOUND'):
            raise ValueError('SELECTED_MATERIAL_READ_NOT_SUCCESSFUL')
        return ob, call

    def resolve(self, ctx, arguments, work):
        if (type(arguments) is not dict or set(arguments) != {'material_observation_ref'}
                or type(arguments['material_observation_ref']) is not str
                or not 1 <= len(arguments['material_observation_ref']) <= 256):
            raise ValueError('EXACT_SELECTED_MATERIAL_REFERENCE_REQUIRED')
        ob, call = self._observation(ctx, work, arguments['material_observation_ref'])
        selected = call['arguments']
        keys = {'course_ref','week_ref','material_ref','material_sha256'}
        if type(selected) is not dict or set(selected) != keys:
            raise ValueError('EXACT_SELECTED_COURSE_WEEK_VERSION_REQUIRED')
        catalog = self.owner.studio.catalog
        fresh = catalog.read(ctx, **selected)
        historical = ob['result']
        for key in ('material','course_ref','week_ref','structure','original_material_sha256',
                    'view_version','view_sha256','span'):
            # The original Registry freezes JSON arrays. A Source dataclass may
            # represent that same array as a tuple; compare exact published bytes.
            if canonical(historical.get(key)) != canonical(fresh.get(key)):
                raise ValueError('SELECTED_MATERIAL_VIEW_CHANGED')
        material = fresh['material']
        matches = [x for x in catalog.locators if (x.course_ref,x.week_ref,x.binding.material_ref,
            x.binding.material_sha256) == tuple(selected[k] for k in
                ('course_ref','week_ref','material_ref','material_sha256'))]
        if len(matches) != 1:
            raise ValueError('EXACT_SELECTED_COURSE_WEEK_VERSION_REQUIRED')
        binding = matches[0].binding
        lesson = self.owner.materials.get(binding.material_ref)
        if (lesson != binding.as_runtime_binding()
                or self.owner.lessons.get(binding.lesson_ref) != lesson
                or self.owner.source_view.student_views.get(binding.material_ref) != binding.student_view
                or material['lesson_ref'] != binding.lesson_ref):
            raise ValueError('SELECTED_MATERIAL_ORIGINAL_TUTOR_BINDING_REQUIRED')
        # Re-read through the original Tutor source port as well. Its exact
        # message revision/hash and whole original owner anchors stay decisive.
        pack = self.owner.read_material(ctx, binding.material_ref)
        self.owner.sources.validate_dependencies(ctx, pack['source_bindings'])
        if digest(pack['material']) != binding.material_sha256:
            raise ValueError('SELECTED_MATERIAL_ORIGINAL_SOURCE_CHANGED')
        self._current(ctx, work)
        return dict(lesson_ref=binding.lesson_ref, material_ref=binding.material_ref,
                    material_sha256=binding.material_sha256)


def registered_material_gate(sources, registrations, *, common_purpose):
    """Resolve configured L1 student material using its original purpose-bound reader."""
    readers = {}
    views = []
    for record in registrations:
        view = StudentMaterialView(**record['student_view'])
        if view.material_ref in readers:
            raise ValueError('DUPLICATE_REGISTERED_MATERIAL')
        binding = bind_lesson_material(sources, sources.context(), message_ref=record['message_ref'],
                                       student_view=view)
        readers[view.material_ref] = BoundMaterialReader(sources, binding)
        views.append(view)

    def read(ctx, material_ref):
        reader = readers.get(material_ref)
        if reader is None:
            raise LookupError('NO_REGISTERED_MATERIAL')
        return reader.read_material(ctx, material_ref)
    return SourcePurposeGate(sources, read_material=read, student_views=views,
                             common_purpose=common_purpose)
