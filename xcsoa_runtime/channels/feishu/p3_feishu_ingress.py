"""Thin guard over original P4/ingress durable facts. No processing database.

Original owners inspect raw+journal state and capture atomically. A recovered
raw record without a proven handling receipt is UNKNOWN, never business replay.
This module cannot mint FEISHU identity or upgrade the synthetic Controller.
"""
from xcsoa_runtime.channels.feishu.feishu_sandbox import FeishuEventDTO


def _result(status,raw='NOT_ATTEMPTED',handling='NOT_ATTEMPTED',ref=None):
    return dict(status=status,raw_status=raw,handling_status=handling,core_ref=ref)



def project_handling(snapshot,body_sha256):
    """Project original durable raw/handling metadata; None means writer check.

    This helper grants nothing. The original owner must supply the combined
    snapshot under current P4 and namespace scope. No in-memory default ABSENT.
    """
    if (type(snapshot) is not dict or set(snapshot)!={'status','body_sha256','core_ref'}
            or snapshot['status'] not in ('ABSENT','HANDLED','ARCHIVED_UNKNOWN','UNKNOWN','CONFLICT')):
        return _result('HANDLING_UNKNOWN','UNKNOWN','UNKNOWN')
    state = snapshot['status']
    if state!='ABSENT':
        if snapshot['body_sha256']!=body_sha256:
            return _result('HANDLING_UNKNOWN','STORED','UNKNOWN')
        if state=='HANDLED' and type(snapshot['core_ref']) is str and snapshot['core_ref']:
            return _result('DUPLICATE','DUPLICATE','DUPLICATE',snapshot['core_ref'])
        return _result('HANDLING_UNKNOWN','STORED','UNKNOWN',snapshot['core_ref'])
    if snapshot['body_sha256'] is not None or snapshot['core_ref'] is not None:
        return _result('HANDLING_UNKNOWN','UNKNOWN','UNKNOWN')
    return None


def make_guarded_ingress(owner_port):
    """Adapt an original-owner port to route_offline_capture.ingress_port.

    is_current_context, inspect_delivery and capture_once belong to the original
    writer/P4, not to this adapter. inspect_delivery must read durable combined
    facts after restart. capture_once rechecks under the same original writer.
    """
    def ingress(*,ctx,event_identity,source_ref,normalized_event):
        if owner_port is None:
            return _result('REJECTED')
        if (type(normalized_event) is not FeishuEventDTO
                or event_identity!=normalized_event.identity()):
            return _result('REJECTED')
        if owner_port.is_current_context(ctx,event_identity) is not True:
            return _result('REJECTED')
        snapshot = owner_port.inspect_delivery(ctx,event_identity)
        disposition = project_handling(snapshot,normalized_event.body_sha256)
        if disposition is not None:
            return disposition
        if owner_port.is_current_context(ctx,event_identity) is not True:
            return _result('REJECTED')
        # No B.ingest then legacy.submit sequence. Only the original writer may
        # perform the combined ingest/Controller action and return its receipt.
        return owner_port.capture_once(ctx=ctx,event_identity=event_identity,
            source_ref=source_ref,normalized_event=normalized_event)
    return ingress
