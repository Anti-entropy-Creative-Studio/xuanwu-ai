"""Structured provider-authored Tutor summary; no tools, model calls or State.

Only factual, typed claims are admitted here. Hint quality and whether a source
quote discloses an answer remain separate semantic evaluation requirements.
"""
import copy
import json
from xcsoa_runtime.workspace.storage import canonical


def summary_contract(context, feedback, feedback_observation_ref):
    history=context['learning_context']
    status=('SOURCE_BOUND' if history.get('status')=='SOURCE_BOUND'
            and history.get('source_bindings') else 'UNKNOWN')
    actions={'INCORRECT':'RETRY_SAME_QUESTION','CORRECT':'RETRIEVAL_OR_NEAR_TRANSFER',
             'UNDETERMINED':'CLARIFY_BASIS'}
    correctness=feedback['grade']['correctness']
    if correctness not in actions:raise ValueError('MODEL_SUMMARY_FEEDBACK_STATUS')
    return dict(schema='STUDIO_TUTOR_SUMMARY_CONTRACT_V1',permission_effect='NONE',
        reply_schema='STUDIO_TUTOR_REPLY_V1',reply_fields=['schema','adjustment','summary'],
        reply_field_types=dict(schema='string',adjustment='string',summary='object'),
        expected=dict(question_id=context['question']['question_id'],
            feedback_observation_ref=feedback_observation_ref,observed_correctness=correctness,
            learner_answer=None,history_status=status,next_step=actions[correctness],
            learner_effect='NOT_EVALUATED'),
        additional_summary_field='source_quote',
        source_quote_rule='Exact visible general-rule quote, at most 512 characters. Preserve its subject and negation; do not use the quote to reveal the target repair. The adjustment asks the checkpoint instead of rewriting the rule.',
        authorship='PROVIDER_FINAL_ONLY',semantic_status='INDEPENDENT_REVIEW_REQUIRED')


def decode_summary(text,contract,visible_material):
    """Validate an explicit provider reply without supplying missing model text."""
    def pairs(rows):
        value={}
        for k,v in rows:
            if k in value:raise ValueError('MODEL_SUMMARY_CONTRACT_DUPLICATE_FIELD')
            value[k]=v
        return value
    try:
        reply=json.loads(text,object_pairs_hook=pairs,parse_constant=lambda _:
            (_ for _ in ()).throw(ValueError('MODEL_SUMMARY_CONTRACT_NONFINITE')))
    except (TypeError,json.JSONDecodeError) as exc:
        raise ValueError('MODEL_SUMMARY_CONTRACT_REQUIRED') from exc
    if (type(reply) is not dict or set(reply)!={'schema','adjustment','summary'}
            or reply['schema']!='STUDIO_TUTOR_REPLY_V1'
            or type(reply['adjustment']) is not str or not reply['adjustment'].strip()
            or len(reply['adjustment'])>6000 or type(reply['summary']) is not dict
            or set(reply['summary'])!=set(contract['expected'])|{'source_quote'}):
        raise ValueError('MODEL_SUMMARY_CONTRACT_REQUIRED')
    summary=reply['summary']
    for key,expected in contract['expected'].items():
        if canonical(summary[key])!=canonical(expected):
            raise ValueError('MODEL_SUMMARY_CLAIM_MISMATCH:'+key)
    quote=summary['source_quote']
    if type(quote) is not str or not quote.strip() or len(quote)>512:
        raise ValueError('MODEL_SUMMARY_SOURCE_QUOTE_REQUIRED')
    paths=[row['path'] for row in visible_material if quote in row['text']]
    if not paths:raise ValueError('MODEL_SUMMARY_SOURCE_QUOTE_NOT_VISIBLE')
    return copy.deepcopy(reply),paths
