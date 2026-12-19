"""Source-owner publication fence port used by derived F0 projections.

A fence is supplied by the same M03/L1 owner that authorizes the messages. It
must serialize relevant revocation with the whole publish/read linearization
section. F0 does not implement a second ACL or declare a callback chain atomic.
"""
from dataclasses import dataclass


PENDING_CROSS_OWNER_INTERFACE = "PENDING_CROSS_OWNER_INTERFACE:SOURCE_EPOCH_FENCE_REQUIRED"


class SourceEpochFenceError(PermissionError):
    pass


@dataclass(frozen=True)
class SourceEpochSnapshot:
    subject: str
    scope_ref: str
    message_refs: tuple
    anchors: tuple
    policy_epoch: int
    qualification: str


def open_publication_fence(authorization, subject, scope_ref, message_refs, anchors):
    """Return an owner-issued context manager or fail closed.

    The owner must hold its revocation/read lease from __enter__ until __exit__.
    A missing, legacy, malformed or exception-raising factory is never replaced
    by another F0-side permission check.
    """
    factory = getattr(authorization, "publication_fence", None)
    if not callable(factory):
        raise SourceEpochFenceError(PENDING_CROSS_OWNER_INTERFACE)
    try:
        fence = factory(subject, scope_ref, tuple(message_refs),
                        anchors=tuple(dict(anchor) for anchor in anchors))
    except SourceEpochFenceError:
        raise
    except PermissionError as exc:
        raise SourceEpochFenceError(str(exc)) from exc
    except Exception as exc:
        raise SourceEpochFenceError(
            "PENDING_CROSS_OWNER_INTERFACE:SOURCE_EPOCH_FENCE_UNAVAILABLE") from exc
    if not callable(getattr(fence, "__enter__", None)) or not callable(
            getattr(fence, "__exit__", None)):
        raise SourceEpochFenceError(
            "PENDING_CROSS_OWNER_INTERFACE:SOURCE_EPOCH_FENCE_INVALID")
    return fence
