"""Explicit local ModelProvider identities. No service/load/generation side effects."""
from dataclasses import asdict,dataclass,replace,InitVar,field
import hashlib,json,math,os,re,struct
from pathlib import Path
from functools import lru_cache

@lru_cache(maxsize=1)
def historical_profiles():
    """Data for replaying the standalone pre-product CLI fixtures."""
    path = Path(__file__).resolve().parents[2] / 'config/model_profiles/historical.json'
    if not path.is_file():
        default_row = {
            'profile_id': 'personal_solo_default',
            'model_key': 'qwen4-35b-a3b',
            'instance_id': 'personal-solo-local',
            'model_root': 'local',
            'model_type': 'qwen',
            'text_model_type': 'qwen',
            'architectures': ['QwenForCausalLM'],
            'layers': 32,
            'hidden_size': 4096,
            'bits': 4,
            'group_size': 64,
            'quant_mode': 'affine',
        }
        return {
            'sprint_output_profile': 'personal_solo_sprint',
            'backend_name': 'mlx-llm-mac-arm64-apple-metal-advsimd',
            'p3': default_row,
            'p5': [default_row],
            'p14': {
                'model': 'qwen4-35b-a3b',
                'model_key': 'qwen4-35b-a3b',
                'instance_id': 'personal-solo-local',
                'definition_root': '~/.xuanwu/models',
                'definition_pins': {},
                'model_root': '~/.xuanwu/models',
                'model_file_pins': {},
                'context_length': 16384,
                'template_sha256': '',
            },
        }
    return json.loads(path.read_text())


SPRINT_OUTPUT_PROFILE = historical_profiles()['sprint_output_profile']

EMPTY_OVERRIDES='44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a'

def _hash(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()).hexdigest()

@dataclass(frozen=True)
class ModelProviderConfig:
    profile_id: str
    model_key: str
    instance_id: str
    model_root: str
    model_type: str
    text_model_type: str
    architectures: tuple
    layers: int
    hidden_size: int
    bits: int
    group_size: int
    quant_mode: str
    experts: int = 0
    active_experts: int = 0
    quant_overrides_sha256: str | None = EMPTY_OVERRIDES
    definition_root: str | None = None
    selected_variant: str | None = None
    indexed_identifier: str | None = None
    backend: str = 'lmstudio-native-mlx'
    backend_name: str = 'mlx-llm-mac-arm64-apple-metal-advsimd'
    backend_version: str | None = None
    backend_manifests: tuple = ()
    pin_weight_headers: bool = False
    api_host: str = '127.0.0.1'
    api_port: int = 1234
    cli_path: str = field(default_factory=lambda: str(Path.home()/'.lmstudio/bin/lms'))
    context_length: int = 16384
    parallel: int = 1
    reasoning: str = 'off'
    temperature: float = .3
    max_output_tokens: int = 1536
    store: bool = False
    min_free_percent: int = 5
    configured_role: str | None = None
    vision_enabled: bool = False
    vision_max_bytes: int = 4194304
    vision_max_pixels: int = 4194304
    vision_witness_public_key: str | None = None

    lmstudio_stream: bool = True
    omlx_stream: bool = True
    thinking_budget: int | None = None
    sampler_by_stage: tuple = field(default=(), kw_only=True)
    ssd_cache_root: str | None = None
    ssd_cache_dir: str | None = None
    ssd_cache_max_size: str | None = None
    hot_cache_write_through: bool | None = None
    wire_mode: str = 'LEGACY_EXACT'

    @classmethod
    def from_role_profile(cls, document, role):
        """Hydrate the existing deployment profile. The role selects the model."""
        if role not in ('FAST', 'DEEP', 'VISION') or document.get('role') != role:
            raise ValueError('MODEL_PROFILE_ROLE_MISMATCH')
        values = dict(document['config'])
        if values.get('configured_role', role) != role:
            raise ValueError('MODEL_PROFILE_ROLE_MISMATCH')
        if 'profile_fingerprint' in document and _hash(values) != document['profile_fingerprint']:
            raise ValueError('MODEL_PROFILE_FINGERPRINT_MISMATCH')
        if values.get('backend') == 'omlx':
            values.setdefault('backend_name', 'omlx')
            values.setdefault('cli_path', '')
        values.update(configured_role=role, backend_manifests=(), backend_version=None)
        values['architectures'] = tuple(values['architectures'])
        for name in ('cli_path', 'model_root', 'definition_root'):
            if values.get(name):
                values[name] = str(Path(values[name]).expanduser())
        return cls(**values)

    # Construction gate only: excluded from as_dict and legacy fingerprints.
    reasoning_on_opt_in: InitVar[bool] = field(default=False, kw_only=True)

    extended_output_opt_in: InitVar[bool] = field(default=False, kw_only=True)

    def __post_init__(self, reasoning_on_opt_in=False, extended_output_opt_in=False):
        if self.sampler_by_stage != ():
            from .omlx import freeze_stage_options
            if self.backend != 'omlx':
                raise ValueError('STAGE_PROFILE_BACKEND_UNQUALIFIED')
            frozen = freeze_stage_options(self.sampler_by_stage, self.reasoning)
            object.__setattr__(self, 'sampler_by_stage', frozen)
        if type(self.lmstudio_stream) is not bool or not self.lmstudio_stream and self.configured_role is None:
            raise ValueError('LMSTUDIO_STREAM_PROFILE_INVALID')
        if self.backend == 'omlx':
            if type(self.omlx_stream) is not bool or (self.thinking_budget is not None and
                    (type(self.thinking_budget) is not int or not 0 <= self.thinking_budget <= self.max_output_tokens)):
                raise ValueError('OMLX_REQUEST_PROFILE_INVALID')
            if any(v is not None for v in (self.ssd_cache_dir, self.ssd_cache_root,
                    self.ssd_cache_max_size, self.hot_cache_write_through)):
                if not all(isinstance(p,str) and Path(p).is_absolute() and '..' not in Path(p).parts
                           for p in (self.ssd_cache_root, self.ssd_cache_dir)):
                    raise ValueError('OMLX_CACHE_DIRECTORY')
                root = Path(self.ssd_cache_root).resolve()
                cache = Path(self.ssd_cache_dir).resolve()
                model_directory = Path(self.model_root).resolve()
                if (not root.is_dir() or root == Path(root.anchor) or root not in cache.parents
                        or any(path.exists() and not path.is_dir() for path in (cache, *cache.parents))
                        or cache.is_relative_to(model_directory) or model_directory.is_relative_to(cache)):
                    raise ValueError('OMLX_CACHE_DIRECTORY')
                if (not isinstance(self.ssd_cache_max_size,str) or not re.fullmatch(
                        r'auto|[1-9][0-9]*(?:\.[0-9]+)?(?:MB|GB|TB)', self.ssd_cache_max_size)
                        or self.hot_cache_write_through is not None and type(self.hot_cache_write_through) is not bool):
                    raise ValueError('OMLX_CACHE_POLICY')
        if (type(self.vision_enabled) is not bool or self.vision_enabled and not self.configured_role
                or type(self.vision_max_bytes) is not int or not 1 <= self.vision_max_bytes <= 4194304
                or type(self.vision_max_pixels) is not int or not 1 <= self.vision_max_pixels <= 4194304
                or self.vision_witness_public_key is not None and
                   (not self.vision_enabled or re.fullmatch('[0-9a-f]{64}', self.vision_witness_public_key) is None)):
            raise ValueError('MODEL_VISION_PROFILE_INVALID')
        if type(reasoning_on_opt_in) is not bool:
            raise ValueError('EXPLICIT_REASONING_OPT_IN_REQUIRED')
        if type(extended_output_opt_in) is not bool:
            raise ValueError('EXPLICIT_EXTENDED_OUTPUT_OPT_IN_REQUIRED')
        sprint_output=(self.profile_id==SPRINT_OUTPUT_PROFILE and self.reasoning=='on'
            and extended_output_opt_in and self.max_output_tokens==3072)
        if self.configured_role == 'VISION' and not self.vision_enabled:
            raise ValueError('MODEL_VISION_PROFILE_INVALID')
        if self.configured_role not in (None,'FAST','DEEP','VISION'):
            raise ValueError('MODEL_PROFILE_ROLE_MISMATCH')
        if self.configured_role is None and (extended_output_opt_in or self.profile_id==SPRINT_OUTPUT_PROFILE) and not sprint_output:
            raise ValueError('SPRINT_OUTPUT_PROFILE_REQUIRED')
        strings=[self.profile_id,self.model_key,self.instance_id,self.model_type,self.text_model_type,self.quant_mode]
        if any(type(x) is not str or not x or len(x)>256 for x in strings):raise ValueError('MODEL_CONFIG_IDENTITY')
        if self.configured_role is None and self.backend != 'lmstudio-native-mlx':
            raise ValueError('MODEL_CONFIG_UNSUPPORTED_BACKEND')
        from xcsoa_runtime.model_provider.wire_adapter import WIRES
        if not isinstance(self.backend, str) or self.backend not in WIRES:
            raise ValueError('MODEL_CONFIG_UNSUPPORTED_BACKEND')
        paths=[self.model_root,*self.backend_manifests]
        if self.backend != 'omlx' or self.cli_path:
            paths.append(self.cli_path)
        if self.definition_root is not None:paths.append(self.definition_root)
        if any(type(p) is not str or not Path(p).is_absolute() or '..' in Path(p).parts for p in paths):raise ValueError('MODEL_CONFIG_PATH')
        if self.api_host not in ('127.0.0.1','::1') or type(self.api_port) is not int or not 1<=self.api_port<=65535:raise ValueError('MODEL_CONFIG_LOCAL_API_REQUIRED')
        if type(self.architectures) is not tuple or not self.architectures or any(type(x) is not str for x in self.architectures):raise ValueError('MODEL_CONFIG_ARCHITECTURE')
        if type(self.backend_manifests) is not tuple or type(self.pin_weight_headers) is not bool:raise ValueError('MODEL_CONFIG_PIN_CONTRACT')
        if self.backend_manifests and (type(self.backend_version) is not str or not self.backend_version):raise ValueError('MODEL_CONFIG_BACKEND_VERSION')
        if any(type(x) is not int or x<1 for x in (self.layers,self.hidden_size,self.bits,self.group_size)):raise ValueError('MODEL_CONFIG_DIMENSIONS')
        if (type(self.experts) is not int or type(self.active_experts) is not int or
                not 0<=self.active_experts<=self.experts or bool(self.experts)!=bool(self.active_experts)):
            raise ValueError('MODEL_CONFIG_EXPERTS')
        if self.quant_overrides_sha256 is not None or self.configured_role is None:
            if not isinstance(self.quant_overrides_sha256, str) or not re.fullmatch('[0-9a-f]{64}', self.quant_overrides_sha256):
                raise ValueError('MODEL_CONFIG_QUANT_OVERRIDES')
        if (type(self.context_length) is not int or self.context_length<2 or
                type(self.max_output_tokens) is not int or self.max_output_tokens<1 or
                (self.configured_role is None and self.max_output_tokens>(3072 if sprint_output else 1536)) or
                self.max_output_tokens>=self.context_length or type(self.parallel) is not int or self.parallel<1 or
                self.configured_role is None and (self.parallel!=1 or not 2048<=self.context_length<=262144)):
            raise ValueError('MODEL_CONFIG_BUDGET')
        if (type(self.reasoning) is not str or self.reasoning not in ('off','on')
                or (self.reasoning=='on' and self.configured_role is None and not reasoning_on_opt_in)
                or self.store is not False or type(self.temperature) not in (int,float)
                or not math.isfinite(self.temperature) or not 0<=self.temperature<=2):raise ValueError('MODEL_CONFIG_SAMPLING')
        if type(self.min_free_percent) is not int or not 5<=self.min_free_percent<=90:raise ValueError('MODEL_CONFIG_RESOURCE_FLOOR')
        if self.reasoning=='on' and self.configured_role is None:
            # Replay of the P14 opt-in retains its original observation contract.
            snapshot = historical_profiles()['p14']
            spec = historical_profiles()['p5'][-1]
            key = snapshot['model_key']
            fields = ('model_type', 'text_model_type', 'layers', 'hidden_size', 'bits',
                      'group_size', 'quant_mode', 'experts', 'active_experts', 'backend_version')
            if (self.model_key != key or self.indexed_identifier != key
                    or self.selected_variant != snapshot['selected_variant'] or not self.definition_root
                    or Path(self.definition_root).parts[-2:] != tuple(key.split('/'))
                    or Path(self.model_root).parts[-2:] != Path(snapshot['model_root']).parts[-2:]
                    or self.architectures != tuple(spec['architectures'])
                    or any(getattr(self, field) != spec[field] for field in fields)
                    or self.quant_overrides_sha256 != EMPTY_OVERRIDES
                    or self.backend_name != historical_profiles()['backend_name']
                    or not self.backend_manifests or not self.pin_weight_headers or self.min_free_percent < 20
                    or self.context_length != 16384 or self.max_output_tokens != (3072 if sprint_output else 1536)
                    or self.temperature != .3):
                raise ValueError('REASONING_ON_QUALIFIED_5BIT_PROFILE_REQUIRED')

    def m1_model_role(self):
        """Roles belong to deployment registration and cannot be inferred from a weight format."""
        if self.configured_role is None:
            raise ValueError('MODEL_PROFILE_ROLE_REQUIRED')
        return self.configured_role

    def _omit_default_transport_fields(self, data):
        if self.sampler_by_stage:
            data['sampler_by_stage'] = {stage: dict(fields) for stage, fields in self.sampler_by_stage}
        else:
            data.pop('sampler_by_stage')
        if self.lmstudio_stream:
            data.pop('lmstudio_stream')
        for name in ('omlx_stream','thinking_budget','ssd_cache_root','ssd_cache_dir',
                     'ssd_cache_max_size','hot_cache_write_through'):
            if self.backend != 'omlx' or data[name] is None:
                data.pop(name)

    def as_dict(self):
        data = asdict(self)
        if data.get('wire_mode') == 'LEGACY_EXACT':
            data.pop('wire_mode', None)
        self._omit_default_transport_fields(data)
        if not self.vision_enabled:
            for name in ('vision_enabled', 'vision_max_bytes', 'vision_max_pixels', 'vision_witness_public_key'):
                data.pop(name)
        if self.configured_role is None:
            del data['configured_role']
        return data
    @property
    def fingerprint(self):return _hash(self.as_dict())
    @property
    def chat_path(self):
        return '/v1/chat/completions' if self.backend == 'omlx' else '/api/v1/chat'
    @property
    def endpoint(self):return 'http://'+('['+self.api_host+']' if ':' in self.api_host else self.api_host)+':'+str(self.api_port)+self.chat_path


def studio_sprint_reasoning_config(base, *, reasoning_on_opt_in=False, extended_output_opt_in=False):
    """Named3072 combined-output opt-in; no load, API or separate reasoning budget.

    Both ephemeral permissions must be explicitly re-supplied when hydrating or
    replacing this profile. Legacy off/on configurations are unchanged.
    """
    if type(base) is not ModelProviderConfig:raise ValueError('EXPLICIT_MODEL_PROVIDER_CONFIG_REQUIRED')
    if reasoning_on_opt_in is not True or type(reasoning_on_opt_in) is not bool:
        raise ValueError('EXPLICIT_REASONING_OPT_IN_REQUIRED')
    if extended_output_opt_in is not True or type(extended_output_opt_in) is not bool:
        raise ValueError('EXPLICIT_EXTENDED_OUTPUT_OPT_IN_REQUIRED')
    return replace(base,profile_id=SPRINT_OUTPUT_PROFILE,reasoning='on',max_output_tokens=3072,
        reasoning_on_opt_in=True,extended_output_opt_in=True)


def _historical_config(values):
    fields = dict(values)
    for key in ('model_root', 'definition_root'):
        if fields.get(key):
            fields[key] = str(Path(fields[key]).expanduser())
    fields['architectures'] = tuple(fields['architectures'])
    fields['backend_manifests'] = tuple(str(Path(path).expanduser()) for path in fields.get('backend_manifests', ()))
    return ModelProviderConfig(**fields)


def default_p3_config():
    """Historical CLI replay only. The registered service supplies its own role profiles."""
    return _historical_config(historical_profiles()['p3'])


def installed_profiles():
    """Legacy P5 observation fixtures, retained for replay of their original evidence."""
    return {row['profile_id']: _historical_config(row) for row in historical_profiles()['p5']}


def select_config(config):
    if config is None:return default_p3_config()
    if type(config) is not ModelProviderConfig:raise ValueError('EXPLICIT_MODEL_PROVIDER_CONFIG_REQUIRED')
    return config


READY_PROFILE_SCHEMA = 'MODEL_READY_PROFILE_V1'
READY_OBSERVATION_SCHEMA = 'MODEL_READY_OBSERVATION_V1'


def _ready_text(value, code):
    if type(value) is not str or not value.strip() or len(value) > 512:
        raise ValueError(code)


def _ready_hash(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}', value) is None:
        raise ValueError('PROFILE_IDENTITY_HASH_REQUIRED')


@dataclass(frozen=True)
class ProfileExpectation:
    """Frozen Host inputs, never a READY receipt or an authority grant.

    Role policy, current instance identity, and original Owner references must
    already be qualified by their producers. NativeLifecycle compares them to
    the same read-only observation; missing facts fail closed. This object does
    not create a lease, queue grant, LoadOperation, budget or backend generation.
    Legacy ModelProviderConfig serialization/fingerprints are unchanged.
    """
    config: ModelProviderConfig
    role: str
    qualified_roles: tuple
    instance_ref: str
    backend_generation: str | None
    model_identity_sha256: str
    tokenizer_identity_sha256: str
    template_identity_sha256: str
    processor_identity_sha256: str
    processor_kind: str
    owner_epoch: int
    lease_ref: str
    sponsor_ref: str
    queue_grant_ref: str | None
    waiter_ref: str
    absolute_deadline: float
    load_operation_ref: str | None = None
    load_attempt_ref: str | None = None
    max_age_seconds: float = 5.0

    def __post_init__(self):
        if type(self.config) is not ModelProviderConfig:
            raise ValueError('EXPLICIT_MODEL_PROVIDER_CONFIG_REQUIRED')
        if (type(self.role) is not str or self.role not in ('FAST', 'DEEP', 'VISION')
                or type(self.qualified_roles) is not tuple or not self.qualified_roles
                or any(type(r) is not str or r not in ('FAST', 'DEEP', 'VISION') for r in self.qualified_roles)
                or len(set(self.qualified_roles)) != len(self.qualified_roles)
                or self.role not in self.qualified_roles):
            raise ValueError('PROFILE_ROLE_UNQUALIFIED')
        if self.backend_generation is not None or self.config.configured_role is None:
            _ready_text(self.backend_generation, 'PROFILE_OWNER_IDENTITY_REQUIRED')
        for value in (self.instance_ref, self.lease_ref,
                      self.sponsor_ref, self.waiter_ref):
            _ready_text(value, 'PROFILE_OWNER_IDENTITY_REQUIRED')
        if self.config.configured_role is None or self.queue_grant_ref is not None:
            _ready_text(self.queue_grant_ref, 'PROFILE_OWNER_IDENTITY_REQUIRED')
        if self.backend_generation in ('UNKNOWN', 'UNOBSERVED', 'NOT_PROVEN'):
            raise ValueError('INSTANCE_GENERATION_UNKNOWN')
        for value in (self.model_identity_sha256, self.tokenizer_identity_sha256,
                      self.template_identity_sha256, self.processor_identity_sha256):
            _ready_hash(value)
        if self.processor_kind not in ('TEXT_ONLY', 'MEDIA_PROCESSOR', 'STATIC_IMAGE_VISION'):
            raise ValueError('PROFILE_PROCESSOR_REQUIRED')
        if type(self.owner_epoch) is not int or self.owner_epoch < 1:
            raise ValueError('PROFILE_OWNER_EPOCH_REQUIRED')
        if (self.load_operation_ref is None) != (self.load_attempt_ref is None):
            raise ValueError('PROFILE_LOAD_LINEAGE_REQUIRED')
        if self.load_operation_ref is not None:
            _ready_text(self.load_operation_ref, 'PROFILE_LOAD_LINEAGE_REQUIRED')
            _ready_text(self.load_attempt_ref, 'PROFILE_LOAD_LINEAGE_REQUIRED')
        if (type(self.absolute_deadline) not in (int, float)
                or not math.isfinite(self.absolute_deadline) or self.absolute_deadline <= 0
                or type(self.max_age_seconds) not in (int, float)
                or not math.isfinite(self.max_age_seconds) or not 0 < self.max_age_seconds <= 30):
            raise ValueError('PROFILE_DEADLINE_REQUIRED')

    def effective_config(self):
        """The precise runtime view; disk-path identity remains separately pinned."""
        c = self.config
        return dict(backend=c.backend, backend_name=c.backend_name,
                    backend_version=c.backend_version, model_key=c.model_key,
                    model_type=c.model_type, text_model_type=c.text_model_type,
                    architectures=list(c.architectures), layers=c.layers,
                    hidden_size=c.hidden_size, experts=c.experts, active_experts=c.active_experts,
                    bits=c.bits, group_size=c.group_size, quant_mode=c.quant_mode,
                    quant_overrides_sha256=c.quant_overrides_sha256,
                    selected_variant=c.selected_variant, indexed_identifier=c.indexed_identifier,
                    alias=c.instance_id, context_length=c.context_length,
                    parallel=c.parallel, reasoning=c.reasoning,
                    max_output_tokens=c.max_output_tokens, temperature=c.temperature,
                    store=c.store, api_host=c.api_host, api_port=c.api_port)

    def owner_binding(self):
        return dict(owner_epoch=self.owner_epoch, lease_ref=self.lease_ref,
                    sponsor_ref=self.sponsor_ref, queue_grant_ref=self.queue_grant_ref,
                    waiter_ref=self.waiter_ref, load_operation_ref=self.load_operation_ref,
                    load_attempt_ref=self.load_attempt_ref,
                    absolute_deadline=self.absolute_deadline)

    @property
    def fingerprint(self):
        data = asdict(self)
        self.config._omit_default_transport_fields(data['config'])
        return _hash(data)


@dataclass(frozen=True, eq=False)
class ProfileBinding:
    """One expiring observation issued by the original NativeLifecycle.

    Equal JSON is not issuer identity. Consumers also require this exact object
    from that lifecycle and reobserve its instance; deserialize/restart cannot
    turn an old READY into authority. A receipt does not retain a resource lease.
    """
    schema: str
    expectation_sha256: str
    config_identity_sha256: str
    expected_config_sha256: str
    effective_config_sha256: str
    role: str
    model_key: str
    alias: str
    instance_ref: str
    backend_generation: str | None
    model_identity_sha256: str
    tokenizer_identity_sha256: str
    template_identity_sha256: str
    processor_identity_sha256: str
    processor_kind: str
    context_capacity: int
    output_capacity: int
    owner_binding_sha256: str
    observation_ref: str
    observation_sha256: str
    observed_at: float
    expires_at: float

    def as_dict(self):
        return asdict(self)

    @property
    def reference(self):
        return 'ready-profile:' + _hash(self.as_dict())


def _file_stamp(path):
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


@lru_cache(maxsize=512)
def _deployed_file_digest(path, stamp, header_only=False):
    if header_only:
        with path.open('rb') as stream:
            prefix = stream.read(8)
            if len(prefix) != 8:
                raise RuntimeError('MODEL_WEIGHT_HEADER_BOUND')
            size = struct.unpack('<Q', prefix)[0]
            if not 0 < size <= 67108864 or size + 8 > stamp[2]:
                raise RuntimeError('MODEL_WEIGHT_HEADER_BOUND')
            header = stream.read(size)
        if len(header) != size:
            raise RuntimeError('MODEL_WEIGHT_HEADER_BOUND')
        result = _hash(dict(header_sha256=hashlib.sha256(header).hexdigest(), bytes=stamp[2]))
    else:
        with path.open('rb') as stream:
            hasher = hashlib.sha256()
            for block in iter(lambda: stream.read(1024 * 1024), b''):
                hasher.update(block)
            result = hasher.hexdigest()
    if _file_stamp(path) != stamp:
        raise RuntimeError('MODEL_FILE_DRIFT')
    return result


def identity_pins(config, *, registered=None):
    cfg=select_config(config);root=Path(cfg.model_root)
    files=[root/name for name in ('config.json','model.safetensors.index.json','tokenizer_config.json','tokenizer.json','chat_template.jinja')]
    for extra in ('tiktoken.model', 'tokenization_qwen4.py', 'encoding_qwen4.py'):
        if (root / extra).is_file():
            files.append(root / extra)
    if cfg.vision_enabled:
        files.extend(root/name for name in ('preprocessor_config.json', 'processor_config.json')
                     if (root/name).is_file())
    if cfg.pin_weight_headers:
        # Extend the P5 identity without changing the legacy seven-file default.
        files.extend(root/name for name in ('generation_config.json','processor_config.json',
            'preprocessor_config.json','video_preprocessor_config.json','special_tokens_map.json',
            'added_tokens.json') if (root/name).is_file())
    if cfg.definition_root is not None:files.extend(Path(cfg.definition_root)/n for n in ('model.yaml','manifest.json'))
    files.extend(Path(p) for p in cfg.backend_manifests)
    pins = {str(p): _deployed_file_digest(p, _file_stamp(p)) for p in files if p.is_file()}
    if cfg.pin_weight_headers:
        index_path = root/'model.safetensors.index.json'
        if not cfg.configured_role or index_path.exists():
            if not cfg.configured_role and len(pins)!=len(files):
                raise RuntimeError('MODEL_REQUIRED_PIN_FILE_MISSING')
            index = json.loads(index_path.read_text())
            names = sorted(set(index['weight_map'].values()))
        else:
            names = ['model.safetensors'] if (root/'model.safetensors').is_file() else []
        if not names:raise RuntimeError('MODEL_WEIGHT_INDEX_EMPTY')
        for name in names:
            if type(name) is not str or Path(name).name!=name or not name.endswith('.safetensors'):raise RuntimeError('MODEL_WEIGHT_INDEX_PATH')
            path=root/name
            if path.is_symlink():raise RuntimeError('MODEL_WEIGHT_SYMLINK')
            pins[str(path)+'#header-and-size'] = _deployed_file_digest(path, _file_stamp(path), True)
    if registered is not None:
        if not isinstance(registered, dict):
            raise ValueError('INVALID_REGISTERED_MODEL_PINS')
        # Preserve registered model and definition digests at deployment. Historical
        # runtime manifests are not part of the selected model's content identity.
        roots = [root] + ([Path(cfg.definition_root)] if cfg.definition_root else [])
        expected = {name: value for name, value in registered.items()
                    if isinstance(name, str) and any(Path(name).is_relative_to(base) for base in roots)}
        if str(root/'config.json') not in expected or any(pins.get(k) != v for k, v in expected.items()):
            raise RuntimeError('REGISTERED_MODEL_FILE_DRIFT')
    return pins


def verify_disk_identity(config, *, strict=False, expected_config_sha256=None):
    cfg=select_config(config)
    if type(strict) is not bool:raise ValueError('EXPLICIT_DISK_IDENTITY_MODE_REQUIRED')
    raw=(Path(cfg.model_root)/'config.json').read_bytes()
    if expected_config_sha256 is not None:
        _ready_hash(expected_config_sha256)
        if hashlib.sha256(raw).hexdigest()!=expected_config_sha256:raise RuntimeError('MODEL_FILE_DRIFT')
    data=json.loads(raw);text=data.get('text_config',data)
    expected=dict(model_type=cfg.model_type,architectures=list(cfg.architectures))
    if any(data.get(k)!=v for k,v in expected.items()):raise RuntimeError('MODEL_DISK_FAMILY_OR_ARCHITECTURE')
    experts = text.get('num_experts', 0)
    if (cfg.configured_role and experts is None and text.get('enable_moe_block') is False
            and text.get('expert_intermediate_size') is None and text.get('top_k_experts') is None):
        # Some dense configurations explicitly disable the expert block and use JSON null for its size.
        experts = 0
    if (text.get('model_type')!=cfg.text_model_type or text.get('num_hidden_layers')!=cfg.layers
            or text.get('hidden_size')!=cfg.hidden_size or experts!=cfg.experts
            or text.get('num_experts_per_tok',0)!=cfg.active_experts):raise RuntimeError('MODEL_DISK_STRUCTURE')
    quant=data.get('quantization',data.get('quantization_config',{}))
    if any(quant.get(k)!=v for k,v in dict(bits=cfg.bits,group_size=cfg.group_size,mode=cfg.quant_mode).items()):raise RuntimeError('MODEL_DISK_QUANTIZATION')
    overrides={k:v for k,v in quant.items() if k not in ('bits','group_size','mode')}
    if cfg.quant_overrides_sha256 is not None and _hash(overrides) != cfg.quant_overrides_sha256:
        raise RuntimeError('MODEL_DISK_QUANT_OVERRIDES')
    if strict:
        # The same immutable bytes must prove every declared model dimension.
        # Ordinary Python equality would accept booleans as integer dimensions.
        actual=dict(model_type=data.get('model_type'),architectures=data.get('architectures'),
            text_model_type=text.get('model_type'),layers=text.get('num_hidden_layers'),
            hidden_size=text.get('hidden_size'),experts=experts,
            active_experts=text.get('num_experts_per_tok',0),bits=quant.get('bits'),
            group_size=quant.get('group_size'),quant_mode=quant.get('mode'),
            quant_overrides_sha256=_hash(overrides))
        declared=dict(model_type=cfg.model_type,architectures=list(cfg.architectures),
            text_model_type=cfg.text_model_type,layers=cfg.layers,hidden_size=cfg.hidden_size,
            experts=cfg.experts,active_experts=cfg.active_experts,bits=cfg.bits,
            group_size=cfg.group_size,quant_mode=cfg.quant_mode,
            quant_overrides_sha256=cfg.quant_overrides_sha256)
        if cfg.quant_overrides_sha256 is None:
            del actual['quant_overrides_sha256'], declared['quant_overrides_sha256']
        if _hash(actual)!=_hash(declared):raise RuntimeError('MODEL_DISK_EXACT_IDENTITY_MISMATCH')
    for path in cfg.backend_manifests:
        backend=json.loads(Path(path).read_text())
        if backend.get('name')!=cfg.backend_name or backend.get('version')!=cfg.backend_version:raise RuntimeError('MODEL_BACKEND_MANIFEST_DRIFT')
    return dict(profile_id=cfg.profile_id,model_type=cfg.model_type,layers=cfg.layers,
        experts=cfg.experts,active_experts=cfg.active_experts,quantization=quant,
        backend_version=cfg.backend_version,weight_scope='metadata+header+size pins; full payload content NOT_VERIFIED')


def resolve_local_omlx_model_root(model_key: str, *, default_root: str | None = None) -> str:
    """Resolve an oMLX model directory under ~/.omlx/models without mutating disk profile JSON."""
    if default_root:
        cand = Path(default_root).expanduser()
        if (cand / 'config.json').is_file():
            return str(cand)
    base = Path.home() / '.omlx' / 'models'
    direct = base / model_key
    if (direct / 'config.json').is_file():
        return str(direct)
    if base.is_dir():
        for sub in sorted(base.iterdir()):
            nested = sub / model_key
            if sub.is_dir() and (nested / 'config.json').is_file():
                return str(nested)
    return str(Path(default_root).expanduser()) if default_root else str(direct)


def attach_omlx_ssd_write_through(
    config: ModelProviderConfig,
    *,
    ssd_cache_dir: str | None = None,
    ssd_cache_max_size: str = '48GB',
    hot_cache_write_through: bool = True,
) -> ModelProviderConfig:
    """Attach persistent SSD KV write-through fields in-memory for oMLX roles (0 disk JSON drift)."""
    if config.backend != 'omlx':
        return config
    if config.ssd_cache_dir is not None and config.hot_cache_write_through is not None:
        return config
    target_raw = ssd_cache_dir or os.environ.get('OMLX_SSD_CACHE_DIR') or str(Path.home() / '.omlx' / 'ssd_kv_cache')
    target_path = Path(target_raw).expanduser()
    root_path = target_path.parent
    try:
        resolved_root = root_path.resolve()
        resolved_cache = target_path.resolve()
        resolved_model = Path(config.model_root).resolve()
    except OSError:
        return config
    if (not resolved_root.is_dir() or resolved_root == Path(resolved_root.anchor)
            or resolved_root not in resolved_cache.parents
            or (resolved_cache.exists() and not resolved_cache.is_dir())
            or resolved_cache.is_relative_to(resolved_model)
            or resolved_model.is_relative_to(resolved_cache)):
        return config
    return replace(
        config,
        ssd_cache_root=str(resolved_root),
        ssd_cache_dir=str(resolved_cache),
        ssd_cache_max_size=ssd_cache_max_size,
        hot_cache_write_through=bool(hot_cache_write_through),
    )


def derive_omlx_fast_config(base_config: ModelProviderConfig | None = None, *, model_root: str | None = None,
                            wire_mode: str = 'QWEN_NATIVE_DUAL_TRACK_V1', context_length: int = 32768,
                            max_output_tokens: int = 2048,
                            ssd_cache_dir: str | None = None,
                            ssd_cache_max_size: str = '48GB',
                            hot_cache_write_through: bool = True) -> ModelProviderConfig:
    """In-memory FAST profile for Qwen4-35B-A3B-oQ4e-mtp on :8000 oMLX (TRAP-07 zero disk drift)."""
    resolved_root = resolve_local_omlx_model_root('Qwen4-35B-A3B-oQ4e-mtp', default_root=model_root)
    fields = dict(
        profile_id='studio-fast-omlx-qwen4-35b',
        model_key='Qwen4-35B-A3B-oQ4e-mtp',
        instance_id='Qwen4-35B-A3B-oQ4e-mtp',
        model_root=resolved_root,
        model_type='qwen4_moe',
        text_model_type='qwen4_moe_text',
        architectures=('Qwen4MoeForConditionalGeneration',),
        layers=40,
        hidden_size=2048,
        experts=256,
        active_experts=8,
        bits=4,
        group_size=64,
        quant_mode='affine',
        quant_overrides_sha256=None,
        backend='omlx',
        backend_name='omlx',
        backend_version=None,
        backend_manifests=(),
        api_host='127.0.0.1',
        api_port=8000,
        cli_path='',
        context_length=context_length,
        max_output_tokens=max_output_tokens,
        configured_role='FAST',
        vision_enabled=True,
        reasoning='off',
        temperature=0.3,
        omlx_stream=True,
        wire_mode=wire_mode,
    )
    cfg = replace(base_config, **fields) if base_config is not None else ModelProviderConfig(**fields)
    return attach_omlx_ssd_write_through(
        cfg,
        ssd_cache_dir=ssd_cache_dir,
        ssd_cache_max_size=ssd_cache_max_size,
        hot_cache_write_through=hot_cache_write_through,
    )
