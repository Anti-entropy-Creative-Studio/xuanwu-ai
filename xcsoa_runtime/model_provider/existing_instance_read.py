"""Standalone two-RPC existing-instance reader; no prediction/load/CLI paths.

Run with the already installed vendor Python/websockets. No runtime/model
package is imported. Stdout contains only bounded metadata, never prompts.
"""
import json
import secrets
import hashlib
import time
from pathlib import Path

_HIST_PATH = Path(__file__).resolve().parents[2] / 'config/model_profiles/historical.json'
MODEL = json.loads(_HIST_PATH.read_text())['p14']['model'] if _HIST_PATH.is_file() else 'qwen4-35b-a3b'
URL = 'ws://127.0.0.1:1234/llm'

def strict_json(raw):
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError('DUPLICATE_KEY')
            result[key]=value
        return result
    return json.loads(raw,object_pairs_hook=pairs)

def read_state(connect_factory=None, *, include_observation=False, model=MODEL, url=URL):
    if not isinstance(model, str) or not model.strip() or len(model)>256:
        raise ValueError('INSTANCE_OUTSIDE_MODEL_SCOPE')
    if connect_factory is None:
        from websockets.sync.client import connect
        import inspect
        # Only newer websockets versions accept a proxy argument. Earlier
        # versions connect directly already.
        if 'proxy' in inspect.signature(connect).parameters:
            from functools import partial
            connect_factory = partial(connect, proxy=None)
        else:
            connect_factory = connect
    receipts=[]
    with connect_factory(url,open_timeout=5,close_timeout=2,max_size=1048576) as ws:
        ws.send(json.dumps(dict(authVersion=1,clientIdentifier='p14existingstate',clientPasskey=secrets.token_hex(16))))
        if strict_json(ws.recv(timeout=5)).get('success') is not True:
            raise ValueError('AUTH_REFUSED')
        def rpc(name,parameter):
            if name not in ('getModelInfo','getInstanceProcessingState') or len(receipts)>=(3 if include_observation else 2):
                raise ValueError('METHOD_REFUSED')
            call_id=len(receipts)+1
            receipt=dict(method=name,call_id=call_id,status='PREPARED');receipts.append(receipt)
            ws.send(json.dumps(dict(type='rpcCall',endpoint=name,callId=call_id,parameter=parameter)))
            receipt['status']='SENT'
            response=strict_json(ws.recv(timeout=8))
            if response.get('type')!='rpcResult' or type(response.get('callId')) is not int or response['callId']!=call_id:
                raise ValueError('RPC_UNVERIFIED')
            receipt['status']='RESULT_RECEIVED'
            return response['result']
        info=rpc('getModelInfo',dict(specifier=dict(type='query',query=dict(identifier=model)),throwIfNotFound=True))
        ref=info.get('instanceReference');context=info.get('contextLength')
        if info.get('identifier')!=model or type(ref) is not str or not 1<=len(ref)<=256 or type(context) is not int or context<=0:
            raise ValueError('IDENTITY_UNVERIFIED')
        state=rpc('getInstanceProcessingState',dict(specifier=dict(type='instanceReference',instanceReference=ref),throwIfNotFound=True))
        if (type(state) is not dict or type(state.get('status')) is not str
                or len(state['status'])>32 or type(state.get('queued')) is not int or state['queued']<0):
            raise ValueError('STATE_UNVERIFIED')
        result=dict(schema='P14_EXISTING_INSTANCE_STATE_V1',model=model,instance_reference=ref,
                    context_length=context,status=state['status'],queued=state['queued'],rpc_receipts=receipts)
        if include_observation:
            # Re-read the exact instance after processing-state observation. A
            # same-alias replacement is not the same metadata observation.
            final=rpc('getModelInfo',dict(specifier=dict(type='instanceReference',instanceReference=ref),throwIfNotFound=True))
            keys=('identifier','instanceReference','contextLength','modelKey','path',
                  'architecture','format','maxContextLength','sizeBytes','vision')
            before={k:info[k] for k in keys if k in info}
            after={k:final[k] for k in keys if k in final}
            if before!=after:raise ValueError('INSTANCE_OBSERVATION_CHANGED')
            # The documented backend metadata has no generation or component
            # identity guarantee. Do not promote instanceReference (or any
            # unreviewed extra backend field) to backend generation.
            observation=dict(schema='NATIVE_INSTANCE_OBSERVATION_V1',
                instance_ref=ref,model=model,observed_at=time.time(),
                model_metadata=after,backend_generation=None,generation_scope='UNAVAILABLE',
                status='INSTANCE_GENERATION_UNKNOWN',
                missing_profile_facts=['backend_generation','tokenizer_identity',
                    'template_identity','processor_identity','effective_prediction_config',
                    'qualified_roles','owner_binding'],
                source='LMSTUDIO_READ_ONLY_RPC')
            raw=json.dumps(observation,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
            observation['observation_ref']='native-observation:'+hashlib.sha256(raw).hexdigest()
            result.update(schema='P14_EXISTING_INSTANCE_STATE_V2',native_observation=observation)
        return result

def read_observation(connect_factory=None, *, model=MODEL, url=URL, configured=False):
    """Versioned candidate producer; absent backend generation remains a HOLD.

    This is metadata-only and never creates a READY receipt, Owner grant or
    generation identifier. Source qualification is separate from this code.
    """
    if not configured and model != MODEL:
        raise ValueError('INSTANCE_OUTSIDE_MODEL_SCOPE')
    return read_state(connect_factory,include_observation=True,model=model,url=url)

if __name__=='__main__':
    try:
        import sys
        if len(sys.argv) > 3:
            raise ValueError('EXACTLY_ONE_INSTANCE_REQUIRED')
        print(json.dumps(read_observation(model=sys.argv[1] if len(sys.argv)>1 else MODEL, url=sys.argv[2] if len(sys.argv)>2 else URL, configured=len(sys.argv)>2)))
    except Exception as exc:
        print(json.dumps(dict(schema='P14_EXISTING_INSTANCE_STATE_FAILURE_V1',error_class=type(exc).__name__)))
        raise SystemExit(1)
