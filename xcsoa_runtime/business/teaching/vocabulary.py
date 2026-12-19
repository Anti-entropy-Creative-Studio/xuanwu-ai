"""Deterministic worksheet grading, not an English model or course database."""
import hashlib
import json
import re
import unicodedata


def canonical(value):
    return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)


def content_hash(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def text_hash(text):
    return hashlib.sha256(text.encode()).hexdigest()


def normalize_answer(text, rule):
    required={'unicode','strip','casefold','collapse_whitespace'}
    if (type(text) is not str or type(rule) is not dict or set(rule)!=required
            or rule['unicode'] not in ('NONE','NFKC')
            or any(type(rule[k]) is not bool for k in required-{'unicode'})):
        raise ValueError('EXPLICIT_NORMALIZATION_REQUIRED')
    if rule['unicode']=='NFKC':text=unicodedata.normalize('NFKC',text)
    if rule['strip']:text=text.strip()
    if rule['collapse_whitespace']:text=re.sub(r'\s+',' ',text)
    if rule['casefold']:text=text.casefold()
    return text


def parse_homework(text):
    def pairs(rows):
        result={}
        for key,value in rows:
            if key in result:raise ValueError('DUPLICATE_JSON_KEY')
            result[key]=value
        return result
    body=json.loads(text,object_pairs_hook=pairs,parse_constant=lambda value:
        (_ for _ in ()).throw(ValueError('NONFINITE_JSON')))
    if (type(body) is not dict or set(body)!=
            {'assignment_ref','material_ref','material_sha256','answers'}
            or type(body['answers']) is not dict or
            any(type(k) is not str or not k for k in body['answers'])
            or any(type(body[k]) is not str or not body[k]
                   for k in ('assignment_ref','material_ref','material_sha256'))):
        raise ValueError('HOMEWORK_SCHEMA')
    return body


def grade_answers(material, answers, *, material_ref, material_sha256,
                  question_ids, prior_incorrect=None):
    """One explicit key per question; no spelling/synonym inference or execution.

    NEEDS_REVIEW is a repeated incorrect answer on separately approved assignment
    evidence. A single wrong answer is INCORRECT and also review_required.
    """
    prior_incorrect=prior_incorrect or {}
    basis_error=None;index={}
    if material is None:basis_error='MATERIAL_NOT_PROVIDED'
    elif type(material) is not dict or content_hash(material)!=material_sha256:
        basis_error='MATERIAL_HASH_MISMATCH'
    elif material.get('material_ref')!=material_ref or material.get('schema')!='VOCABULARY_MATERIAL_V1':
        basis_error='MATERIAL_IDENTITY_MISMATCH'
    elif type(material.get('questions')) is not list:basis_error='MATERIAL_QUESTIONS_INVALID'
    else:
        for q in material['questions']:
            if type(q) is not dict or type(q.get('question_id')) is not str:
                basis_error='MATERIAL_QUESTION_INVALID';break
            if q['question_id'] in index:basis_error='DUPLICATE_QUESTION_ID';break
            index[q['question_id']]=q
    results=[]
    for qid in question_ids:
        answer=answers.get(qid) if type(answers) is dict else None
        q=index.get(qid);reason=basis_error
        accepted=[];normalized=None;rule=None
        if reason is None:
            if q is None:reason='QUESTION_NOT_IN_MATERIAL'
            elif q.get('ambiguous') is True:reason='AMBIGUOUS_ANSWER_KEY'
            elif (type(q.get('accepted_answers')) is not list or not q['accepted_answers']
                    or any(type(x) is not str for x in q['accepted_answers'])):
                reason='ANSWER_KEY_INCOMPLETE'
            else:
                try:
                    rule=q.get('normalization')
                    accepted=[normalize_answer(x,rule) for x in q['accepted_answers']]
                    if any(not x for x in accepted):raise ValueError('EMPTY_KEY')
                    if answer is None:reason='ANSWER_NOT_SUBMITTED'
                    elif type(answer) is not str:reason='ANSWER_TYPE_UNDETERMINED'
                    else:normalized=normalize_answer(answer,rule)
                except ValueError as exc:reason=str(exc)
        correctness='UNDETERMINED' if reason else 'CORRECT' if normalized in accepted else 'INCORRECT'
        count=prior_incorrect.get(qid,0)
        if type(count) is not int or count<0:raise ValueError('PRIOR_COUNT_INVALID')
        status='NEEDS_REVIEW' if correctness=='INCORRECT' and count>=1 else correctness
        results.append(dict(question_id=qid,answer=answer,status=status,correctness=correctness,
            reason=reason,review_required=correctness=='INCORRECT',prior_incorrect_assignments=count,
            basis=dict(material_ref=material_ref,material_sha256=material_sha256,
                question_id=qid,normalization=rule,
                accepted_answers=q.get('accepted_answers') if q and reason is None else None)))
    return results
