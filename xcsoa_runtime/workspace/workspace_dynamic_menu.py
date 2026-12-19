"""Opt-in data presentation; owns no action execution or permission decision."""
import copy

from xcsoa_runtime.workspace.storage import digest


MENU_V1 = 'WORKSPACE_DYNAMIC_MENU_V1'
SHAPE_V1 = 'ORIGINAL_STAGE_SHAPE_V1'
METADATA_KEYS = ('tool_ref', 'description', 'input_type', 'output_type',
                 'definition_version', 'handler_version', 'registry_ref',
                 'registry_version', 'effect')
OLD_SCHEMA_PARAGRAPH = (
    'In this rendering known_or_expanded_tools is empty because schemas moved to\n'
    'read_invocations/unbound_tool_templates, not because tools were never expanded\n'
    'or executed. Consult those current schemas; do not discover/describe merely\n'
    'because the old list is empty.\n')
MENU_GUIDANCE = (
    'WORKSPACE_DYNAMIC_MENU_V1: known_or_expanded_tools retains every currently\n'
    'expanded full schema. action_affordance.workspace_menu shows the original\n'
    'action forms and current conditional options, not a prescribed workflow.\n'
    'current_options is the concise current view; decision_forms is syntax\n'
    'reference and includes currently BLOCKED forms.\n'
    'BLOCKED invocations are status only, never recommendations. A completed\n'
    'READ with omitted body is different from a genuinely new READ: request\n'
    'its Index ID in stage.restore_refs for the next call, and independently\n'
    'choose a legal original decision now. An unused intent form may express\n'
    'your actual task mapping; consumed intent cannot buy more turns.\n'
    'Discovery remains open: choose original discover for other authorized\n'
    'capabilities, then describe selected unexpanded refs for full schemas.\n'
    'Candidate metadata alone is not an executable schema. Expanded schemas\n'
    'permit proposing new arguments beyond the finite READ rows; original\n'
    'guards and budgets still decide execution. Metadata templates are UNKNOWN\n'
    'for progress until the original Controller evaluates the actual decision.\n'
    'Adjust your plan after real observations; no action order is prescribed.\n'
    'F3 phase scheduling: adaptive_context.phase is the CURRENT call phase.\n'
    'stage.next_stage requests the NEXT independent call phase; writing synthesize\n'
    'beside a current final cannot grant current final eligibility. Under this\n'
    'adaptive contract, the earlier general direct-final guidance is conditional\n'
    'on current_options.final_current_status and the trusted shortcut flag.\n'
    'synthesize means assess the actual evidence on the next call, NOT evidence\n'
    'sufficiency, completion, or a promise to final. It can be selected with a\n'
    'legal non-final action requesting body restoration, before those bodies are\n'
    'visible. A genuinely unused intent may map this input and request restore\n'
    'plus next_stage=synthesize together. A needed new READ may also carry that\n'
    'next phase. On the next call, inspect the returned/restored original text;\n'
    'continue a legal action if insufficient, or final with supported unknowns.\n'
    'Final content must preserve explicit source limitations. A self-check must\n'
    'test the unresolved evidence link; a title/version label alone cannot close\n'
    'a gap when the source requires artifact identity, provenance or validation.\n'
    'Do not consume the last useful non-final action merely waiting to see all\n'
    'text before scheduling assessment. No repeated intent or dummy tool call.\n'
    '阶段不是完成证明：可在合法非Final行动中同时请求正文恢复和下一轮synthesize，\n'
    '下一物理调用再核对原文、决定Final或继续取证；不能本轮追认Final资格。\n')
SHAPE_GUIDANCE = (
    '\nORIGINAL_STAGE_SHAPE_V1: response_shape displays the original Stage JSON\n'
    'types. next_stage is ONE enum string, restore_refs is an array of Index ID\n'
    'strings, never objects. This is model-input data, not constrained decoding.\n'
    'The unchanged original parser rejects invalid types without coercion.\n')


def _strings(maximum=None):
    result = dict(type='array', items=dict(type='string'))
    if maximum is not None:
        result['maxItems'] = maximum
    return result


def _object(kind, properties, required):
    return dict(type='object', additionalProperties=False,
                properties=dict(kind=dict(const=kind), **properties),
                required=['kind', *required])


def decision_forms():
    """Documented valid shapes; not a replacement/equivalence of Core.parse."""
    text = dict(type='string')
    return dict(
        intent=_object('intent', dict(summary=text, missing_inputs=_strings(),
            wait=dict(type='boolean'), work_relation=dict(enum=['same', 'new', 'unclear']),
            input_status=dict(enum=['enough', 'missing', 'unclear']), constraints=_strings(),
            next_mode=dict(enum=['act', 'wait', 'switch', 'clarify'])),
            ['summary', 'missing_inputs', 'wait', 'work_relation']),
        discover=_object('discover', dict(goal=dict(type='string', pattern=r'\S'),
            input_type=text, output_type=text, known_tool_refs=_strings()), ['goal']),
        describe=_object('describe', dict(tool_refs=dict(type='array', minItems=1,
            maxItems=3, items=text)), ['tool_refs']),
        read=_object('read', dict(tool_ref=text, arguments=dict(type='object')),
            ['tool_ref', 'arguments']),
        final=_object('final', dict(answer=dict(type='string', pattern=r'\S'),
            observation_refs=_strings()), ['answer', 'observation_refs']),
        clarify=_object('clarify', dict(question=dict(type='string', pattern=r'\S')), ['question']),
        stop=_object('stop', dict(reason=dict(type='string', pattern=r'\S')), ['reason']))


def candidate_metadata(candidates):
    # discover.known_tool_refs can attach full describe data. Do not expose that
    # schema until the tool is actually in the original Work.schemas.
    return [{key: copy.deepcopy(row[key]) for key in METADATA_KEYS if key in row}
            for row in candidates]


def render_menu(base_frame, basis):
    """Render already qualified facts; no registry/controller calls here."""
    frame = copy.deepcopy(base_frame)
    frame['schema'] = MENU_V1
    # Join already qualified host facts. Hash-only completion rows otherwise
    # require the model to mentally reconcile multiple tables before it can
    # distinguish restoring an old body from executing a new source READ.
    for completed in frame['completed_reads']:
        matches = [row for row in frame['read_invocations']
            if row['tool_ref'] == completed['tool_ref']
            and digest(row['arguments']) == completed['arguments_sha256']]
        if len(matches) == 1:
            row = matches[0]
            completed['invocation'] = dict(tool_ref=row['tool_ref'],
                arguments=copy.deepcopy(row['arguments']))
            completed['new_READ_same_arguments'] = row['prefix_status']
            completed['original_code'] = row.get('original_code')
        completed['existing_body_access'] = dict(
            mechanism='STAGE_RESTORE_REFS_NEXT_CALL_NOT_NEW_SOURCE_READ',
            restore_refs=[completed['index_ref']], body_state=completed['body_state'],
            original_source_revalidation_required=True)
    controls = frame['control_options']
    intent = controls['intent']
    relation_gate = intent['relation_gate_required']
    tool_budget = basis['remaining']['tools'] > 0
    index = basis['adaptive_context']['index']
    has_stage = any(row['evidence_class'] == 'MODEL_DRAFT' for row in index)
    final_phase = controls['final']['phase'] == 'synthesize' and has_stage
    shortcut = controls['final']['allow_direct_final'] and not has_stage
    expanded = {row['tool_ref'] for row in basis['known_or_expanded_tools']}
    candidates = candidate_metadata(basis['capability_candidates'])
    unexpanded = [row['tool_ref'] for row in candidates if row['tool_ref'] not in expanded]
    actions = dict(
        intent=dict(status='CONDITIONAL_ORIGINAL_ADMISSION' if
            intent['status'] == 'UNUSED_CURRENT_INPUT' else 'BLOCKED_REPEATED_OR_UNAVAILABLE_INTENT',
            current_state=intent['status']),
        discover=dict(status='ARGUMENT_DEPENDENT_ORIGINAL_RULES' if tool_budget
            else 'BLOCKED_TOOL_BUDGET', host_preexecuted=False),
        describe=dict(status='ARGUMENT_DEPENDENT_ORIGINAL_RULES' if tool_budget
            else 'BLOCKED_TOOL_BUDGET', unexpanded_candidate_refs=unexpanded,
            already_expanded_refs=sorted(expanded)),
        read=dict(status='ARGUMENT_DEPENDENT_ORIGINAL_EXECUTOR',
            parameter_contract='/known_or_expanded_tools/*/parameter_schema',
            conditional_invocation_ids=[row['candidate_id'] for row in frame['read_invocations']
                if row['prefix_status'] == 'ADMISSIBLE_TO_DISPATCH_CONDITIONAL']),
        final=dict(status='CONDITIONAL_ORIGINAL_EVIDENCE_AND_CONTENT_CHECKS' if
            final_phase or shortcut else 'BLOCKED_SYNTHESIS_NEXT_CALL_REQUIRED',
            **copy.deepcopy(controls['final'])),
        clarify=dict(status='ORIGINAL_RULES_MODEL_JUDGES_GENUINE_MISSING_INPUT',
            omitted_recoverable_body_is_missing_input=False),
        stop=dict(status='ORIGINAL_RULES'))
    if relation_gate:
        for kind, row in actions.items():
            if kind != 'intent':
                row['status'] = 'BLOCKED_PENDING_WORK_RELATION'
    recovery = {row['index_ref']: row for row in frame['restorable_evidence']}
    options = []
    for row in index:
        option = dict(index_ref=row['index_ref'], evidence_class=row['evidence_class'],
            effect='NEXT_MODEL_PROJECTION_ONLY_REVALIDATED')
        if row['index_ref'] in recovery:
            option.update({key: recovery[row['index_ref']][key] for key in
                ('observation_ref', 'result_status', 'payload_kind', 'body_state')})
        options.append(option)
    frame['workspace_menu'] = dict(
        permission_effect='NONE', semantic_sufficiency='NOT_CHECKED',
        actions=actions, decision_forms=decision_forms(),
        forms_scope='DOCUMENTED_VALID_SHAPES_NOT_A_NEW_PARSER_OR_PERMISSION',
        exploration=dict(open=True, original_kinds=['discover', 'describe', 'read'],
            capability_candidates=candidates, full_schema_after='ORIGINAL_DESCRIBE',
            metadata_progress='UNKNOWN_UNTIL_ORIGINAL_CONTROLLER', finite_menu_exhaustive=False),
        schema_visibility=[dict(tool_ref=ref, schema_state='EXPANDED' if ref in expanded
            else 'CANDIDATE_ONLY') for ref in sorted(expanded | {row['tool_ref'] for row in candidates})],
        restore_options=options,
        rollback_options=[row['index_ref'] for row in index if row['evidence_class'] == 'MODEL_DRAFT'],
        blocked_invocation_ids=[row['candidate_id'] for row in frame['read_invocations']
            if row['prefix_status'] == 'BLOCKED'],
        action_order='MODEL_CHOICE_NOT_FIXED_WORKFLOW')
    # Put qualified current choices beside (not inside) the complete syntax
    # reference. A generic valid JSON shape is not a currently valid action.
    forms = frame['workspace_menu']['decision_forms']
    frame['current_options'] = dict(
        permission_effect='NONE_ORIGINAL_ADMISSION_REQUIRED',
        decision_forms={kind: copy.deepcopy(forms[kind]) for kind in ('intent', 'final')
            if not actions[kind]['status'].startswith('BLOCKED')},
        new_read_invocations=[dict(candidate_id=row['candidate_id'], tool_ref=row['tool_ref'],
            arguments=copy.deepcopy(row['arguments'])) for row in frame['read_invocations']
            if not relation_gate and row['prefix_status']=='ADMISSIBLE_TO_DISPATCH_CONDITIONAL'],
        other_authorized_tool_exploration=not relation_gate and tool_budget,
        full_schemas='/known_or_expanded_tools',
        argument_dependent_actions=['discover', 'describe', 'read'] if not relation_gate and tool_budget else [],
        final_current_status=actions['final']['status'],
        stage_next_stage_effect='NEXT_INDEPENDENT_CALL_ONLY_NOT_CURRENT_FINAL_ELIGIBILITY',
        missing_input_or_stop_forms=['clarify', 'stop'] if not relation_gate else [],
        finite_options_exhaustive=False)
    frame['current_options']['phase_scheduling'] = dict(
        current_phase=controls['final']['phase'],
        current_final_status=actions['final']['status'],
        next_phase_field='/stage/next_stage',
        assessment_phase='synthesize',
        assessment_effect='NEXT_CALL_EVIDENCE_ASSESSMENT_NOT_COMPLETION',
        may_schedule_before_restored_body_visible=True,
        requires_current_legal_nonfinal_decision=True,
        unused_intent_available=not actions['intent']['status'].startswith('BLOCKED'),
        source_and_permission_guards='UNCHANGED',
        no_legal_nonfinal_action='CLARIFY_GENUINE_MISSING_INPUT_OR_STOP_NOT_DUMMY_ACTION')
    frame['proof']['base_frame_sha256'] = base_frame['proof']['frame_sha256']
    frame['proof'].pop('frame_sha256')
    frame['proof']['frame_sha256'] = digest(frame)
    return frame


def stage_shape():
    """Data hint for unchanged V2 Stage syntax, without normalization."""
    ref = dict(type='string', maxLength=120, pattern=r'\S')
    refs = dict(type='array', maxItems=16, uniqueItems=True, items=ref)
    stage = dict(type='object', additionalProperties=False,
        required=['summary', 'evidence_refs', 'hypotheses', 'next_stage', 'restore_refs', 'tool_refs'],
        properties=dict(summary=dict(type='string', maxLength=1200, pattern=r'\S'),
            evidence_refs=refs, restore_refs=copy.deepcopy(refs),
            hypotheses=dict(type='array', maxItems=4,
                items=dict(type='string', maxLength=240, pattern=r'\S')),
            next_stage=dict(type='string', enum=['map', 'evidence', 'check', 'synthesize']),
            tool_refs=dict(refs, maxItems=3), rollback_to=dict(anyOf=[dict(type='null'), ref])))
    value = dict(schema=SHAPE_V1, purpose='MODEL_INPUT_HINT_NOT_PROVIDER_CONSTRAINED_DECODING',
        response_contract='ADAPTIVE_RESPONSE_V2',
        next_stage_semantics=dict(
            scope='C1_C2_C3_COMPLEX_FINAL_WITHOUT_TRUSTED_SHORTCUT',
            applies_to='NEXT_INDEPENDENT_MODEL_CALL_NOT_CURRENT_DECISION',
            synthesize='May be scheduled BEFORE bodies are visible, with a legal non-final action. '
                'Allows assessing final AFTER requested restoration on the next call. '
                'Does not assert sufficient evidence or task completion, and does not force final. '
                'That next call may still choose any original legal action.',
            map_evidence_check='Final stays blocked on the next call; no tool action is forced.',
            restore_refs='Requested original bodies are restored for the next call in any phase; '
                'source, scope, version, permission and final evidence checks remain required.'),
        envelope_schema=dict(type='object', additionalProperties=False, required=['decision', 'stage'],
            properties=dict(decision=dict(type='object'), stage=stage)),
        original_validation='UNCHANGED_PARSE_ADAPTIVE_RESPONSE',
        defaults='ONLY_ORIGINAL_V2_OMITTED_ROLLBACK_TO_AUDITED_NULL',
        hidden_reasoning_requested=False)
    value['shape_sha256'] = digest(value)
    return value
