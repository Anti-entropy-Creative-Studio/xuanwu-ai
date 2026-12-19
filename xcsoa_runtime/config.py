"""Bounded WP14 config subset, not a general JSON Schema engine."""
import json
from dataclasses import dataclass
from .errors import AdmissionError
FIELDS={"schema_version","config_version","environment_profile","storage_ref","timezone","cloud_enabled","live_enabled","max_turns","request_budget_seconds"}
OVERRIDES={"max_turns","request_budget_seconds"}
@dataclass(frozen=True)
class RuntimeConfig:
    schema_version: int
    config_version: int
    environment_profile: str
    storage_ref: str
    timezone: object
    cloud_enabled: bool
    live_enabled: bool
    max_turns: int
    request_budget_seconds: int
def decode(raw):
    if type(raw) is not str or len(raw.encode())>65536:raise AdmissionError("CONFIG_SIZE_OR_TYPE")
    def pairs(xs):
        d={}
        for k,v in xs:
            if k in d:raise AdmissionError("CONFIG_DUPLICATE_KEY")
            d[k]=v
        return d
    def nonfinite(_):raise AdmissionError("CONFIG_NONFINITE")
    try:value=json.loads(raw,object_pairs_hook=pairs,parse_constant=nonfinite)
    except (ValueError,RecursionError):raise AdmissionError("CONFIG_INVALID_JSON") from None
    def depth(v,n=0):
        if n>16:raise AdmissionError("CONFIG_DEPTH")
        if isinstance(v,dict):
            for x in v.values():depth(x,n+1)
        if isinstance(v,list):
            for x in v:depth(x,n+1)
    depth(value)
    if type(value) is not dict or set(value)-FIELDS:raise AdmissionError("CONFIG_UNKNOWN_FIELD")
    return value
def load_config(profile_json,*,release_defaults=None,maintenance_overrides=None):
    if profile_json is None:raise AdmissionError("EXPLICIT_PROFILE_REQUIRED")
    value=dict(release_defaults or {})
    if set(value)-FIELDS:raise AdmissionError("CONFIG_UNKNOWN_FIELD")
    value.update(decode(profile_json));overrides=maintenance_overrides or {}
    if type(overrides) is not dict or set(overrides)-OVERRIDES:raise AdmissionError("OVERRIDE_NOT_ALLOWED")
    value.update(overrides)
    if set(value)!=FIELDS:raise AdmissionError("CONFIG_MISSING_FIELD")
    if value["environment_profile"] not in {"research","test","staging","production"}:raise AdmissionError("PROFILE_INVALID")
    for k,lo,hi in [("schema_version",1,1),("config_version",1,1000000),("max_turns",1,50),("request_budget_seconds",1,300)]:
        if type(value[k]) is not int or not lo<=value[k]<=hi:raise AdmissionError("CONFIG_NUMBER_INVALID")
    for k in ["cloud_enabled","live_enabled"]:
        if type(value[k]) is not bool:raise AdmissionError("CONFIG_BOOLEAN_REQUIRED")
        if value[k]:raise AdmissionError("LIVE_OR_CLOUD_NOT_AUTHORIZED")
    if value["storage_ref"]!="SYNTHETIC_RUN":raise AdmissionError("STORAGE_REF_UNBOUND")
    if value["timezone"] not in (None,"UTC"):raise AdmissionError("TIMEZONE_NOT_BOUND_FOR_THIS_PROFILE")
    return RuntimeConfig(**value)
