"""Explicit local model experiment port. Never synthetic_only, no hidden repair."""
import hashlib, json, threading, time, subprocess, re, sys
from xcsoa_runtime.model_provider import native_transport as native
from xcsoa_runtime.workspace.storage import canonical
class NativeProvider:
    model_tested = True
    _blocked=False
    def __init__(self,*,reasoning_profile='LEGACY_OFF',limits_profile='BASELINE',expected_instance_reference=None):
        if expected_instance_reference is not None and (type(expected_instance_reference) is not str or not 1<=len(expected_instance_reference)<=256):
            raise ValueError('EXISTING_INSTANCE_REFERENCE_REQUIRED')
        self.expected_instance_reference=expected_instance_reference
        if type(reasoning_profile) is not str or reasoning_profile not in (
                'LEGACY_OFF','P14_EXPLICIT_OFF_V1','P14_ADAPTIVE_ON_V1'):
            raise ValueError('REASONING_PROFILE_REQUIRED')
        self.reasoning_profile=reasoning_profile
        native.runtime_limits(limits_profile)
        if limits_profile != 'BASELINE' and reasoning_profile == 'LEGACY_OFF':
            raise ValueError('SMOKE_REQUIRES_EXPLICIT_REASONING_PROFILE')
        self.limits_profile=limits_profile
        self._limits_identity=limits_profile
        self._profile_identity=(reasoning_profile,
            'on' if reasoning_profile=='P14_ADAPTIVE_ON_V1' else 'off',
            5 if reasoning_profile=='LEGACY_OFF' else 20)
        self.last_evidence={}
        self.uncertain=False
        self.instance_state=None
    def _selected_profile(self):
        if self.limits_profile != self._limits_identity:
            raise RuntimeError('MODEL_REASONING_PROFILE_CHANGED')
        native.runtime_limits(self.limits_profile)
        if (type(self.reasoning_profile) is not str
                or self.reasoning_profile not in ('LEGACY_OFF','P14_EXPLICIT_OFF_V1','P14_ADAPTIVE_ON_V1')
                or self._profile_identity!=(self.reasoning_profile,
                    'on' if self.reasoning_profile=='P14_ADAPTIVE_ON_V1' else 'off',
                    5 if self.reasoning_profile=='LEGACY_OFF' else 20)):
            raise RuntimeError('MODEL_REASONING_PROFILE_CHANGED')
        return self._profile_identity
    @staticmethod
    def _profile_receipt(profile,wire,started,outcome,parser=None,*,limits_profile='BASELINE'):
        """Metadata only; the original transport owns parsing and token bounds."""
        known=('SUCCESS','BUDGET','EMPTY','PROTOCOL','IDENTITY','CONTROL_UNVERIFIED',
            'REPETITION','NETWORK_UNKNOWN','WATCHER_UNKNOWN','PHASE_TIMEOUT',
            'RESOURCE_HOLD','USER_STOP','RESPONSE_PROTOCOL','PROFILE_CHANGED',
            'PERMISSION_DENIED','CONNECTION_REFUSED','BACKEND_UNAVAILABLE')
        if type(outcome) is not str or outcome not in known:outcome='NETWORK_UNKNOWN'
        if parser is not None and type(parser) is not native.NativeVisionStream:
            raise RuntimeError('MODEL_STREAM_RECEIPT_UNVERIFIED')
        usage={} if parser is None else {k:v for k,v in parser.stats.items()
            if k in ('prompt_tokens','completion_tokens','reasoning_tokens',
                'reasoning_chars','reasoning_bytes','events') and type(v) is int and v>=0}
        observed=(outcome=='SUCCESS' and profile[1]=='on' and parser is not None
            and parser.started and parser.ended and parser.reason_started and parser.reason_ended
            and parser.reason_bytes>0 and parser.reason_chars>0 and usage.get('reasoning_tokens',0)>0)
        text='' if parser is None else parser.message
        # Never persist partial/rejected output or arbitrary SSE/exception fields.
        limits=native.runtime_limits(limits_profile)
        return dict(model=native.MODEL,endpoint='http://127.0.0.1:1234/api/v1/chat',
            serialized_body_sha256=hashlib.sha256(wire).hexdigest(),status=outcome,
            backend_started=None if parser is None else parser.started,
            backend_completed=None if parser is None else parser.ended,
            actual_serialized_request=wire.decode(),
            partial_visible_output=text if outcome=='SUCCESS' else '',
            accumulated_visible_sha256=hashlib.sha256(text.encode(errors='surrogatepass')).hexdigest(),
            accumulated_visible_chars=len(text),elapsed=time.monotonic()-started,usage=usage,
            reasoning_content_stored=False,resource_usage='NOT_OBSERVABLE',
            reasoning_profile=profile[0],reasoning_requested=profile[1],
            limits_profile=limits_profile,
            budget_source=None if parser is None else parser.budget_source,
            finish_reason=None if parser is None else parser.finish_reason,
            reasoning_observation='REASONING_STREAM_OBSERVED' if observed else
                'THINKING_REQUESTED / EFFECTIVE_UNKNOWN' if profile[1]=='on' else 'REQUESTED_OFF',
            profile_receipt=dict(schema='P14_NATIVE_REASONING_PROFILE_RECEIPT_V1',
                visible_text_policy='SUCCESS_ONLY_OTHERWISE_HASH_AND_COUNTS',
                raw_sse_preserved=False,reasoning_text_preserved=False,
                reasoning_started=None if parser is None else parser.reason_started,
                reasoning_ended=None if parser is None else parser.reason_ended,
                reasoning_sha256=None if parser is None else parser.reason_hash.hexdigest(),
                reasoning_hash_scope='ACCUMULATED_DECODED_DELTAS_NOT_RAW_SSE',
                final_hash_validation='IMPLIED_BY_ORIGINAL_SUCCESS_ONLY' if outcome=='SUCCESS' else 'UNKNOWN',
                usage_validation='ORIGINAL_SUCCESS' if outcome=='SUCCESS' else 'PARTIAL_UNTRUSTED',
                backend_completed_semantics='CHAT_END_SEEN_NOT_NECESSARILY_VALIDATED',
                output_cap=1536 if limits_profile=='BASELINE' else limits.output_tokens,reasoning_and_visible_share_cap=True,guaranteed_final_reservation=False,
                derived_non_reasoning_output_tokens=(usage['completion_tokens']-usage['reasoning_tokens'])
                    if outcome=='SUCCESS' and 'completion_tokens' in usage and 'reasoning_tokens' in usage else None,
                independently_measured_visible_tokens='UNKNOWN'))
    @staticmethod
    def resource_ok(min_free_percent=5):
        if sys.platform!='darwin':return False
        if type(min_free_percent) is not int or not 5<=min_free_percent<=90:return False
        try:
            from xcsoa_runtime.execution.isolated_subprocess import run_isolated_subprocess
            p=run_isolated_subprocess(['/usr/bin/memory_pressure','-Q'],subprocess_mod=subprocess,capture_output=True,text=True,timeout=2)
            match=re.search(r'System-wide memory free percentage:\s*(\d+)%',p.stdout)
            return bool(p.returncode==0 and match and int(match[1])>=min_free_percent)
        except Exception:return False
    def generate(self,system,snapshot,stop_event,limit_seconds=110):
        self.last_evidence=dict(status='NOT_SUBMITTED',backend_started=False)
        profile=self._selected_profile()
        limits=native.runtime_limits(self.limits_profile)
        legacy=profile[0]=='LEGACY_OFF'
        if not legacy:self.last_evidence.update(phase='PREPARED',transport_entered=False,actual_backend_calls=0)
        resource_check=self.resource_ok if legacy else lambda:self.resource_ok(profile[2])
        armed_at=time.monotonic()
        try:
            if not legacy and (type(limit_seconds) not in (int,float) or not 0<limit_seconds<=limits.provider_seconds):
                raise RuntimeError('MODEL_PREFLIGHT_FAILED')
            deadline=armed_at+limit_seconds
            if not legacy and stop_event.is_set():raise RuntimeError('MODEL_USER_STOP')
            model=native.LocalTextModel()
            if self.uncertain or type(self)._blocked:raise RuntimeError('PREVIOUS_MODEL_RESULT_UNCONFIRMED')
            if not resource_check():raise RuntimeError('RESOURCE_HOLD')
            if self.limits_profile!='BASELINE':model.ready(limits_profile=self.limits_profile)
            else:model.ready()
            state=native.read_existing_instance_state()
            if state['status']!='idle' or state['queued']!=0:
                raise RuntimeError('MODEL_NOT_EXCLUSIVELY_IDLE')
            if self.expected_instance_reference is not None and self.expected_instance_reference!=state['instance_reference']:
                raise RuntimeError('MODEL_INSTANCE_CHANGED')
            if self.instance_state is not None and self.instance_state['instance_reference']!=state['instance_reference']:
                raise RuntimeError('MODEL_INSTANCE_CHANGED')
            self.instance_state=state
            payload=dict(model=native.MODEL,system_prompt=system,
                input=[dict(type='text',content=canonical(snapshot))],reasoning=profile[1],
                max_output_tokens=1536 if self.limits_profile=='BASELINE' else limits.output_tokens,temperature=0.3,stream=True,store=False,integrations=[])
            wire=json.dumps(payload,ensure_ascii=False).encode()
            if self._selected_profile()!=profile:raise RuntimeError('MODEL_REASONING_PROFILE_CHANGED')
            if not legacy and stop_event.is_set():raise RuntimeError('MODEL_USER_STOP')
            if not legacy and time.monotonic()>=deadline:raise RuntimeError('MODEL_PHASE_TIMEOUT')
        except Exception as exc:
            if legacy:raise
            safe=exc.args[0] if type(exc) in (RuntimeError,native.ModelError) and len(exc.args)==1 and type(exc.args[0]) is str else None
            code=safe if safe in ('PREVIOUS_MODEL_RESULT_UNCONFIRMED','RESOURCE_HOLD',
                'MODEL_NOT_EXCLUSIVELY_IDLE','MODEL_REASONING_PROFILE_CHANGED','MODEL_INSTANCE_CHANGED',
                'MODEL_STATE_UNVERIFIED','MODEL_STATE_HELPER_CHANGED','MODEL_NOT_LOADED',
                'MODEL_PERMISSION_DENIED','MODEL_CONNECTION_REFUSED','MODEL_USER_STOP','MODEL_PHASE_TIMEOUT') else 'MODEL_PREFLIGHT_FAILED'
            raise RuntimeError(code) from None
        started=time.monotonic()
        try:
            kwargs={} if self.limits_profile=='BASELINE' else dict(limits_profile=self.limits_profile)
            outcome,parser=model._vision_attempt(payload,time.monotonic()+limit_seconds if legacy else deadline,stop_event,resource_check,**kwargs)
            if not legacy:
                if self._selected_profile()!=profile:raise RuntimeError('MODEL_REASONING_PROFILE_CHANGED')
                self.last_evidence=self._profile_receipt(profile,wire,started,outcome,parser,limits_profile=self.limits_profile)
                self.last_evidence.update(getattr(model,'last_transport',{}))
                self.last_evidence.update(armed_deadline_monotonic=deadline,preflight_seconds=started-armed_at,
                    backend_result_eligible=outcome=='SUCCESS')
        except Exception as exc:
            if legacy:raise
            code='PROFILE_CHANGED' if type(exc) is RuntimeError and exc.args==('MODEL_REASONING_PROFILE_CHANGED',) else 'NETWORK_UNKNOWN'
            self.last_evidence=self._profile_receipt(profile,wire,started,code,limits_profile=self._limits_identity)
            self.last_evidence.update(getattr(model,'last_transport',{}))
            self.uncertain=True;type(self)._blocked=True
            raise RuntimeError('MODEL_'+code) from None
        if not legacy:
            control='USER_STOP' if stop_event.is_set() else 'PHASE_TIMEOUT' if time.monotonic()>=deadline else None
            if control:
                self.last_evidence.update(control_stop=control,backend_result_eligible=False,partial_visible_output='')
                self.uncertain=True;type(self)._blocked=True
                raise RuntimeError('MODEL_'+control)
            if self.last_evidence['status']!='SUCCESS':
                self.uncertain=True;type(self)._blocked=True
                raise RuntimeError('MODEL_'+self.last_evidence['status'])
            return parser.message
        self.last_evidence=dict(model=native.MODEL,endpoint='http://127.0.0.1:1234/api/v1/chat',
            serialized_body_sha256=hashlib.sha256(wire).hexdigest(),status=outcome,
            backend_started=parser.started,backend_completed=parser.ended,
            actual_serialized_request=wire.decode(),partial_visible_output=parser.message,
            elapsed=time.monotonic()-started,usage=parser.stats,
            reasoning_content_stored=False,resource_usage='NOT_OBSERVABLE')
        if outcome!='SUCCESS':
            self.uncertain=True;type(self)._blocked=True
            raise RuntimeError('MODEL_'+outcome)
        return parser.message

class ScriptProvider:
    model_tested = False
    synthetic_only = True
    def __init__(self,decisions):
        self.decisions=list(decisions);self.inputs=[];self.last_evidence={}
    def generate(self,system,snapshot,stop_event,limit_seconds=110):
        self.inputs.append(snapshot)
        if not self.decisions:raise RuntimeError('SCRIPT_EXHAUSTED')
        value=self.decisions.pop(0)
        if callable(value):value=value(snapshot)
        self.last_evidence=dict(status='SCRIPTED_NOT_QWEN')
        return value if isinstance(value,str) else canonical(value)
