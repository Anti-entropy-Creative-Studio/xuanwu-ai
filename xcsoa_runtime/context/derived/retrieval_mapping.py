"""Reversible derived identity for original L1 message anchors.

The four namespace fields come from the original ShardNamespace.key. Mapping
does not authenticate, authorize or resolve a Source. Consumers must return the
preserved anchor to the original Source fence before reading or disclosing it.
"""
from dataclasses import dataclass
from hashlib import sha256
import json

from xcsoa_runtime.context.derived.bundle import EvidenceMessage


SCHEMA = "F0_RETRIEVAL_SOURCE_MAPPING_V1"
_ANCHOR_KEYS = frozenset({"source_ref", "message_ref", "source_version",
                          "message_revision", "content_sha256", "author_id"})


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


@dataclass(frozen=True)
class OriginalSourceMapping:
    namespace: tuple
    scope_ref: str
    anchor_json: str
    logical_thread_ref: str | None = None

    def __post_init__(self):
        if (type(self.namespace) is not tuple or len(self.namespace) != 4
                or any(type(item) is not str or not item for item in self.namespace)
                or type(self.scope_ref) is not str or not self.scope_ref):
            raise ValueError("ORIGINAL_SOURCE_NAMESPACE_AND_SCOPE_REQUIRED")
        if self.logical_thread_ref is not None and (
                type(self.logical_thread_ref) is not str or not self.logical_thread_ref):
            raise ValueError("ORIGINAL_F0_THREAD_REFERENCE_REQUIRED")
        anchor = json.loads(self.anchor_json)
        if (type(anchor) is not dict or not _ANCHOR_KEYS <= anchor.keys()
                or anchor.keys() - _ANCHOR_KEYS - {"source_receipt_id"}):
            raise ValueError("ORIGINAL_SOURCE_ANCHOR_REQUIRED")
        for key in ("source_ref", "message_ref", "author_id"):
            if type(anchor[key]) is not str or not anchor[key]:
                raise ValueError("ORIGINAL_SOURCE_ANCHOR_REFERENCE_REQUIRED")
        for key in ("source_version", "message_revision"):
            if type(anchor[key]) is not int or anchor[key] < 1:
                raise ValueError("ORIGINAL_SOURCE_ANCHOR_VERSION_REQUIRED")
        digest = anchor["content_sha256"]
        if (type(digest) is not str or len(digest) != 64
                or any(char not in "0123456789abcdef" for char in digest)):
            raise ValueError("ORIGINAL_SOURCE_ANCHOR_HASH_REQUIRED")
        if "source_receipt_id" in anchor and (
                type(anchor["source_receipt_id"]) is not str or not anchor["source_receipt_id"]):
            raise ValueError("ORIGINAL_SOURCE_RECEIPT_REFERENCE_REQUIRED")

    @classmethod
    def from_message(cls, namespace, scope_ref, message, *, logical_thread_ref=None):
        if type(message) is not EvidenceMessage:
            raise ValueError("ORIGINAL_EVIDENCE_MESSAGE_REQUIRED")
        return cls(namespace, scope_ref, _canonical(message.anchor()), logical_thread_ref)

    @property
    def anchor(self):
        return json.loads(self.anchor_json)

    @property
    def source_ref(self):
        anchor = self.anchor
        identity = [SCHEMA, list(self.namespace), self.scope_ref,
                    anchor["source_ref"], anchor["message_ref"]]
        return "l1msg-" + sha256(_canonical(identity).encode("utf-8")).hexdigest()

    @property
    def source_revision(self):
        # The original source_version is a separate watermark. Neither that
        # changing watermark nor a fresh receipt changes the message identity.
        anchor = self.anchor
        revision = [anchor["message_revision"], anchor["content_sha256"]]
        return "msgrev-" + sha256(_canonical(revision).encode("utf-8")).hexdigest()

    def to_dict(self):
        result = dict(schema=SCHEMA, namespace=list(self.namespace),
                      scope_ref=self.scope_ref, anchor=self.anchor)
        if self.logical_thread_ref is not None:
            # Original F0 grouping, separate from the platform Thread topology.
            result["logical_thread_ref"] = self.logical_thread_ref
        return result

    @classmethod
    def from_dict(cls, value):
        if (type(value) is not dict
                or not {"schema", "namespace", "scope_ref", "anchor"} <= value.keys()
                or value.keys() - {"schema", "namespace", "scope_ref", "anchor", "logical_thread_ref"}
                or value["schema"] != SCHEMA or type(value["namespace"]) is not list):
            raise ValueError("PERSISTED_SOURCE_MAPPING_UNAVAILABLE")
        return cls(tuple(value["namespace"]), value["scope_ref"],
                   _canonical(value["anchor"]), value.get("logical_thread_ref"))
