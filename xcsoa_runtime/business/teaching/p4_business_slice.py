"""Use the original vocabulary reduction with the authenticated runtime source.

This is a SourceReadPort adapter, not a course, permission or workflow store.
Lesson/assignment/Topic relations must be supplied by their original host owner;
absent relations retain the original UNKNOWN coverage and no-reminder behavior.
"""
from xcsoa_runtime.business.teaching.p3_vocabulary_ports import ArchivedVocabularyPorts
from xcsoa_runtime.business.teaching.p3_vocabulary_ports import MaterialLocator
from xcsoa_runtime.context.runtime_sources import RuntimeSources


class _CurrentMessages:
    def __init__(self, sources):
        self.sources = sources

    def metadata(self, ctx, source_ref):
        self.sources.admit(ctx, source_ref, 'metadata')
        return self.sources.shard_store.metadata(ctx, source_ref)

    def read_message(self, ctx, source_ref, message_ref):
        return self.sources.read_message(ctx, source_ref, message_ref)

    def message_refs(self, ctx, source_ref):
        value = self.sources.message_refs(ctx, source_ref)
        # The platform timestamp/revision is not the host logical message
        # revision. Resolve each current row using the existing source owner.
        rows = []
        for item in value['rows']:
            actual = self.read_message(ctx, source_ref, item['message_ref'])
            if actual is None or actual['source_version'] != value['source_version']:
                raise ValueError('ARRIVAL_SNAPSHOT_CHANGED')
            rows.append(dict(item, message_revision=actual['message_revision']))
        if self.metadata(ctx, source_ref)['version'] != value['source_version']:
            raise ValueError('ARRIVAL_SNAPSHOT_CHANGED')
        return dict(value, rows=rows)


class RuntimeVocabularyPorts(ArchivedVocabularyPorts):
    """Same reduction/read contracts; current P4 replaces fixture source grants."""
    def __init__(self, sources, material_locator, *, member_sources,
                 course_ref=None, topic_ref=None, validate_relation=None,
                 relation_evidence='NOT_PROVIDED'):
        if type(sources) is not RuntimeSources or type(material_locator) is not MaterialLocator:
            raise ValueError('ORIGINAL_RUNTIME_SOURCE_AND_MATERIAL_REQUIRED')
        self.sources = sources
        self.archive = _CurrentMessages(sources)
        self.material = material_locator
        self.member_sources = {key: tuple(value) for key, value in member_sources.items()}
        self.course_ref = course_ref
        self.topic_ref = topic_ref
        self.validate_relation = validate_relation
        self.relation_evidence = relation_evidence

    def authorize(self, ctx, source_ref, purpose, audience):
        if purpose != ctx.purpose or audience != ctx.audience_ref:
            return False
        self.sources.admit(ctx, source_ref)
        return True
