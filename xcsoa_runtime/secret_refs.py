"""Canonical SecretRef metadata and injected fake resolver; no backend discovery."""
from .errors import AdmissionError
FIELDS={"secret_ref_id","backend","service_namespace","account_alias","version","allowed_consumer_ids","rotation_state","metadata_only"}
def resolve(ref,*,consumer,profile,bindings,resolver):
    if type(ref) is not dict or set(ref)!=FIELDS:raise AdmissionError("SECRET_REF_SCHEMA")
    if ref["backend"]!="MACOS_KEYCHAIN" or ref["metadata_only"] is not True:raise AdmissionError("SECRET_BACKEND_REJECTED")
    if type(ref["version"]) is not int or ref["version"]<1 or ref["rotation_state"]!="CURRENT":raise AdmissionError("SECRET_REF_UNAVAILABLE")
    for k in ["secret_ref_id","service_namespace","account_alias"]:
        if type(ref[k]) is not str or not ref[k]:raise AdmissionError("SECRET_REF_SCHEMA")
    if type(ref["allowed_consumer_ids"]) is not list or any(type(x) is not str for x in ref["allowed_consumer_ids"]):raise AdmissionError("SECRET_REF_SCHEMA")
    bound=bindings.get(ref["secret_ref_id"])
    if bound!={"profile":profile,"consumer":consumer} or consumer not in ref["allowed_consumer_ids"]:raise AdmissionError("SECRET_CONSUMER_PROFILE_MISMATCH")
    if getattr(resolver,"synthetic_only",None) is not True:raise AdmissionError("LIVE_SECRET_RESOLUTION_NOT_AUTHORIZED")
    try:value=resolver.resolve(ref)
    except Exception:raise AdmissionError("AUTH_BLOCKED") from None
    if type(value) is not str or not value:raise AdmissionError("AUTH_BLOCKED")
    return value
