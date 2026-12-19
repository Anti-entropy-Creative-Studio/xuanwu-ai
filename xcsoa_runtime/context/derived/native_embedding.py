"""Pinned single-file GGUF embeddings addressed by LM Studio's physical instance handle."""
import hashlib
import json
import math
from functools import lru_cache
from pathlib import Path
from uuid import uuid4

from .embedding_port import (DERIVED_FORMAT, EmbeddingInputRejected, EmbeddingResponseRejected,
                             EmbeddingUnavailable, WitnessedLoopbackEmbedding, _canonical_json,
                             _finite_vector, _lower_hex64)
from xcsoa_runtime.model_provider.existing_instance_read import strict_json
from xcsoa_runtime.model_provider.model_provider_config import _deployed_file_digest, _file_stamp
from xcsoa_runtime.tessera.execution_loop import _current_attempt, wait_external


@lru_cache(maxsize=16)
def gguf_domain(artifact, stamp):
    """Read metadata once per file generation. Weight and tokenizer bytes share the file pin."""
    try:
        from gguf import GGUFReader, LlamaFileType
    except ImportError as exc:
        raise EmbeddingUnavailable('EMBEDDING_CAPABILITY_UNAVAILABLE') from exc
    try:
        reader = GGUFReader(str(artifact))
        architecture = reader.get_field('general.architecture').contents()
        dimensions = int(reader.get_field(architecture + '.embedding_length').contents())
        pooling = int(reader.get_field(architecture + '.pooling_type').contents())
        quant = LlamaFileType(reader.get_field('general.file_type').contents()).name.removeprefix('MOSTLY_')
    except (ValueError, TypeError, AttributeError, IndexError, KeyError, OSError) as exc:
        raise EmbeddingResponseRejected('EMBEDDING_MATH_DOMAIN_MISMATCH') from exc
    if (dimensions <= 0 or pooling < 0 or not reader.get_field('tokenizer.ggml.model')
            or not reader.get_field('tokenizer.ggml.tokens') or _file_stamp(artifact) != stamp):
        raise EmbeddingResponseRejected('EMBEDDING_ARTIFACT_DRIFT')
    return architecture, dimensions, f'gguf:{architecture}:pooling_type:{pooling}', quant


def native_manifest(binding):
    """The pinned registration attests GGUF metadata and the actual backend load configuration."""
    sha = _lower_hex64(binding['artifact_sha256'], 'NATIVE_EMBEDDING_ARTIFACT_PIN')
    runtime = {Path(k).name:v for k,v in binding['backend_files'].items()}
    if not runtime or len(runtime) != len(binding['backend_files']):
        raise EmbeddingInputRejected('NATIVE_EMBEDDING_ENGINE_PINS')
    domain = dict(runtime=runtime, load_config=binding['load_config_sha256'],
                  input_format='PLAIN_UTF8_V1', engine=binding['engine'], artifact=sha)
    return dict(model_artifact_id='sha256:'+sha,
                model_revision=hashlib.sha256(_canonical_json(domain).encode()).hexdigest(),
                tokenizer_artifact_id='gguf:'+sha, tokenizer_revision=sha,
                dimensions=binding['dimensions'], element_type='F32_LE', pooling_id=binding['pooling_id'],
                query_format_id='PLAIN_UTF8_V1', document_format_id=DERIVED_FORMAT,
                normalization_id='L2_UNIT', metric_id='L2', quantization_id=binding['quantization'])


def _rpc(ws, call, method, parameter, fence):
    request = _canonical_json(dict(type='rpcCall', callId=call, endpoint=method, parameter=parameter))
    with fence():
        active = _current_attempt.get()
        if active is None:
            ws.send(request)
        else:
            active[2].submit(ws.send, request).result()
    raw = wait_external('WAIT_TRANSPORT', lambda: ws.recv(timeout=20))
    reply = strict_json(raw)
    if reply.get('type') != 'rpcResult' or type(reply.get('callId')) is not int or reply['callId'] != call:
        raise EmbeddingResponseRejected('EMBEDDING_NATIVE_RPC_REJECTED')
    return reply['result'], request.encode(), raw.encode() if isinstance(raw,str) else raw


def _connect(port):
    from websockets.sync.client import connect
    # A loopback SDK session, with no server autostart or download capability.
    import inspect
    options = {'proxy':None} if 'proxy' in inspect.signature(connect).parameters else {}
    ws = connect(f'ws://127.0.0.1:{port}/embedding', open_timeout=3, close_timeout=2,
                 max_size=2_000_000, **options)
    try:
        ws.send(_canonical_json(dict(authVersion=1, clientIdentifier='tessera-embedding',
                                     clientPasskey=uuid4().hex)))
        if strict_json(ws.recv(timeout=5)).get('success') is not True:
            raise EmbeddingResponseRejected('EMBEDDING_NATIVE_AUTH_REFUSED')
        return ws
    except BaseException:
        ws.close()
        raise


class PinnedNativeLoopbackEmbedding(WitnessedLoopbackEmbedding):
    qualification = 'IN_PROCESS_PINNED_LOOPBACK_OBSERVED'

    def __init__(self, instance_id, port, manifest, operation_owner, binding):
        super().__init__(instance_id, port, manifest, operation_owner)
        self._binding = json.loads(_canonical_json(binding))
        b = self._binding
        if (set(b) != {'artifact','relative_path','artifact_sha256','file_stamp','instance_ref',
                       'model_key','engine','quantization','pooling_id','dimensions',
                       'load_config_sha256','backend_files'}
                or not b['instance_ref'] or not Path(b['artifact']).is_absolute()
                or not Path(b['relative_path']).parts or Path(b['relative_path']).is_absolute()
                or '..' in Path(b['relative_path']).parts or port != 1234
                or not Path(b['artifact']).as_posix().endswith('/'+b['relative_path'])
                or Path(b['artifact']).suffix.lower() != '.gguf' or manifest != native_manifest(b)):
            raise EmbeddingInputRejected('NATIVE_EMBEDDING_PROFILE_MISMATCH')
        _lower_hex64(b['load_config_sha256'],'NATIVE_EMBEDDING_CONFIG_PIN')
        self._pins = {}
        for name, sha in {**b['backend_files'], b['artifact']:b['artifact_sha256']}.items():
            path = Path(name)
            if not path.is_absolute() or path.resolve(strict=True) != path:
                raise EmbeddingInputRejected('NATIVE_EMBEDDING_ARTIFACT_PATH')
            stamp = _file_stamp(path)
            if name == b['artifact'] and not (
                    list(stamp) == b['file_stamp']
                    or (len(b['file_stamp']) == 5 and list(stamp[1:]) == b['file_stamp'][1:])):
                raise EmbeddingResponseRejected('EMBEDDING_ARTIFACT_DRIFT')
            if _deployed_file_digest(path,stamp) != _lower_hex64(sha,'NATIVE_EMBEDDING_FILE_PIN'):
                raise EmbeddingResponseRejected('EMBEDDING_ARTIFACT_DRIFT')
            self._pins[path] = stamp

        artifact = Path(b['artifact'])
        _, dims, pooling, quant = gguf_domain(artifact, self._pins[artifact])
        if (dims, pooling, quant) != (b['dimensions'], b['pooling_id'], b['quantization']):
            raise EmbeddingResponseRejected('EMBEDDING_MATH_DOMAIN_MISMATCH')

    def fetch(self, query, submission_fence):
        raise EmbeddingInputRejected('EMBEDDING_QUALIFIED_OPERATION_REQUIRED')

    def _live_instance_ref(self, fence):
        b = self._binding
        alias = dict(type='query', query=dict(identifier=self.model_id))
        ws = wait_external('WAIT_TOOL_CONNECT', _connect, self.port)
        try:
            info, _, _ = _rpc(ws, 1, 'getModelInfo', dict(specifier=alias, throwIfNotFound=False), fence)
            if (not isinstance(info, dict) or not info.get('instanceReference')
                    or info.get('identifier') != self.model_id
                    or info.get('path') != b['relative_path']
                    or info.get('modelKey') != b['model_key']
                    or info.get('type') != 'embedding'
                    or info.get('sizeBytes') != b['file_stamp'][2]):
                raise EmbeddingResponseRejected('EMBEDDING_LEASE_CHANGED')
            ref = dict(type='instanceReference', instanceReference=info['instanceReference'])
            config, _, _ = _rpc(ws, 2, 'getLoadConfig', dict(specifier=ref), fence)
            if hashlib.sha256(_canonical_json(config).encode()).hexdigest() != b['load_config_sha256']:
                raise EmbeddingResponseRejected('EMBEDDING_LOAD_CONFIG_CHANGED')
            return info['instanceReference']
        finally:
            wait_external('WAIT_TRANSPORT', ws.close)

    def _inventory(self, fence, *, raw=False):
        if raw:
            raise EmbeddingUnavailable('EMBEDDING_CAPABILITY_UNAVAILABLE')
        b = self._binding
        if any(_file_stamp(p) != stamp for p,stamp in self._pins.items()):
            raise EmbeddingResponseRejected('EMBEDDING_ARTIFACT_DRIFT')
        doc = self._exchange('GET','/api/v1/models',None,fence)
        rows = [(m,i) for m in doc['models'] for i in m.get('loaded_instances',[]) if i.get('id')==self.model_id]
        if not rows:
            raise EmbeddingUnavailable('EMBEDDING_CAPABILITY_UNAVAILABLE')
        if len(rows)!=1:
            raise EmbeddingResponseRejected('EMBEDDING_INSTANCE_AMBIGUOUS')
        m,i=rows[0]
        if len(m['loaded_instances']) != 1:
            raise EmbeddingResponseRejected('EMBEDDING_INSTANCE_AMBIGUOUS')
        if (m.get('type')!='embedding' or m.get('key')!=b['model_key'] or
                m.get('format')!='gguf' or i.get('engine')!=b['engine'] or
                m.get('quantization',{}).get('name')!=b['quantization']):
            raise EmbeddingResponseRejected('EMBEDDING_INVENTORY_IDENTITY_MISMATCH')
        return self._live_instance_ref(fence)

    def _vectors(self, texts, expected, fence):
        b = self._binding
        ref = dict(type='instanceReference',instanceReference=expected['lease_id'])
        alias = dict(type='query',query=dict(identifier=self.model_id))
        ws = wait_external('WAIT_TOOL_CONNECT',_connect,self.port)
        call = 0
        def rpc(name, argument):
            nonlocal call
            call += 1
            return _rpc(ws,call,name,argument,fence)
        def verify_instance():
            info,_,_ = rpc('getModelInfo',dict(specifier=alias,throwIfNotFound=False))
            if (not isinstance(info, dict) or info.get('instanceReference')!=ref['instanceReference'] or info.get('identifier')!=self.model_id
                    or info.get('path')!=b['relative_path'] or info.get('modelKey')!=b['model_key']
                    or info.get('type')!='embedding' or info.get('sizeBytes')!=b['file_stamp'][2]):
                raise EmbeddingResponseRejected('EMBEDDING_LEASE_CHANGED')
        try:
            verify_instance()
            config,_,_ = rpc('getLoadConfig',dict(specifier=ref))
            if hashlib.sha256(_canonical_json(config).encode()).hexdigest()!=b['load_config_sha256']:
                raise EmbeddingResponseRejected('EMBEDDING_LOAD_CONFIG_CHANGED')
            tx,rx = hashlib.sha256(), hashlib.sha256()
            vectors = []
            for text in texts:
                # This request selects the previously attested physical instance even if
                # an alias is removed/rebound between the two surrounding observations.
                result,request,response = rpc('embedString',dict(modelSpecifier=ref,inputString=text))
                for hasher,data in ((tx,request),(rx,response)):
                    hasher.update(len(data).to_bytes(8,'big'))
                    hasher.update(data)
                row = _finite_vector(result['embedding'],self.manifest['dimensions'])
                if not math.isclose(math.hypot(*row),1.0,rel_tol=1e-4):
                    raise EmbeddingResponseRejected('EMBEDDING_NORMALIZATION_MISMATCH')
                vectors.append(row)
            verify_instance()
            return tuple(vectors),tx.hexdigest(),rx.hexdigest()
        except EmbeddingResponseRejected as exc:
            if str(exc) == 'EMBEDDING_NATIVE_RPC_REJECTED':
                # Attribute a failed physical call to a lost generation only
                # when a fresh inventory observation confirms the change.
                verify_instance()
            raise
        finally:
            wait_external('WAIT_TRANSPORT',ws.close)
