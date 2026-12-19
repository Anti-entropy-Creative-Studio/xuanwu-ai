"""Separate implementation, certification and live decisions; no enable switch."""
from .contracts import ContractError


def assess(catalog, action, *, unresolved_bv=(), affected_feishu=True):
    kinds = {"ISOLATED_CODE", "SYNTHETIC_TEST", "GLOBAL_CERTIFICATION",
             "FEISHU_LIVE", "OTHER_LIVE"}
    if action not in kinds:
        raise ContractError("UNKNOWN_ACTION_CLASS")
    if set(unresolved_bv) - {"BV-01", "BV-02", "BV-03"}:
        raise ContractError("UNKNOWN_BLOCKING_VERIFICATION")
    if type(affected_feishu) is not bool:
        raise ContractError("INVALID_FEISHU_SCOPE")
    states = catalog.readiness_states()
    blockers = []
    if action == "GLOBAL_CERTIFICATION":
        blockers = sorted(set(unresolved_bv) & {"BV-01", "BV-02"})
        blockers.append("GLOBAL_CERTIFICATION_PENDING")
    elif action in {"FEISHU_LIVE", "OTHER_LIVE"}:
        blockers = ["LIVE_ENABLEMENT_BLOCKED"]
        if action == "FEISHU_LIVE" and affected_feishu and "BV-03" in unresolved_bv:
            blockers.append("BV-03")
    return {"action": action, "allowed": not blockers,
            "blockers": blockers, "states": states,
            "meaning": "M00 scope decision only; never a live execution approval"}
