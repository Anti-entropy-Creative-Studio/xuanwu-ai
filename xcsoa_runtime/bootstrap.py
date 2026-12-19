from .ports import Ownership
from .errors import AdmissionError
from .config import RuntimeConfig,load_config
from dataclasses import asdict
import json
def close_owned(resources,closed):
    errors=[]
    for r in reversed(resources):
        if r.ownership is Ownership.OWNED and id(r.value) not in closed:
            closed.add(id(r.value))
            try:r.value.close()
            except Exception:errors.append("RESOURCE_CLOSE_FAILED")
    return errors
def build_application(config,resources,*,id_factory=None,event_adapter=None,inbound_policy=None):
    resources=tuple(resources);closed=set()
    try:
        if any(type(r.ownership) is not Ownership for r in resources):raise AdmissionError("OWNERSHIP_REQUIRED")
        names=[r.name for r in resources]
        if len(set(names))!=len(names) or set(names)!={"db","channel","provider","clock"}:raise AdmissionError("DEPENDENCIES_REQUIRED")
        if len({id(r.value) for r in resources})!=len(resources):raise AdmissionError("RESOURCE_ALIAS")
        deps={r.name:r.value for r in resources}
        if type(config) is not RuntimeConfig:raise AdmissionError("CONFIG_REQUIRED")
        load_config(json.dumps(asdict(config)))
        if config.environment_profile!="test" or config.live_enabled or config.cloud_enabled:raise AdmissionError("SYNTHETIC_PROFILE_REQUIRED")
        if any(getattr(deps[n],"synthetic_only",None) is not True for n in ['channel','provider','clock']):raise AdmissionError("LIVE_ADAPTER_NOT_AUTHORIZED")
        if id_factory is not None and not callable(id_factory):raise AdmissionError("ID_FACTORY_REQUIRED")
        deps["id_factory"]=id_factory
        if (event_adapter is None) != (inbound_policy is None):raise AdmissionError("INBOUND_BINDING_REQUIRED")
        if event_adapter is not None and getattr(event_adapter,"synthetic_only",None) is not True:raise AdmissionError("LIVE_EVENT_ADAPTER_NOT_AUTHORIZED")
        deps["event_adapter"]=event_adapter
        deps["inbound_policy"]=inbound_policy
        from bot import Application
        return Application(config,deps,resources,closed)
    except BaseException:
        close_owned(resources,closed)
        raise
async def run_application(app,message,*,approved=False,maintenance=False,instance_lock=None,preflight_proof=None):
    if approved is not True or maintenance or app.closed:raise AdmissionError("START_NOT_ADMITTED")
    from ops.preflight import consume_proof
    # An authenticated M03 Application requires its current distribution proof.
    # Legacy measurements remain available only to the legacy consumer scope.
    scope="SYNTHETIC_LOCAL_QUALIFICATION" if app.event_adapter is not None else "LEGACY_MEASUREMENT"
    consume_proof(preflight_proof,app.config,required_scope=scope)
    if instance_lock is None or not instance_lock.acquire():raise AdmissionError("INSTANCE_LOCK_UNAVAILABLE")
    try:return await app.on_message(message)
    finally:instance_lock.release()

def run_registered_service(control):
    """Operator entry for the installed persistent service, sharing the existing M02 shutdown owner."""
    from scripts.studio_product_service import run_product
    return run_product(control)
