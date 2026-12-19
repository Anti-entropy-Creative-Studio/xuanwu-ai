"""W9: Host -> SourceGroup provenance for one authenticated Feishu delivery.

The Host must be able to tell the Raw/Source owner *which* registration row a
delivery belongs to, using only facts the transport already attested:

    provider, tenant, app, capture binding id/version, capture profile,
    registry platform, external id type, mapping ref/version, source ref, chat

Nothing here is inferred from a chat name, a member list, message text, an
attachment name or a caller-supplied dict. This module creates no table, no
registration row and no second permission source: it only joins the existing
M03 binding projection to the existing ``RegistryNamespace`` configuration and
rejects any mismatch.

Join basis (the only accepted one):

    provenance.provider       == binding.provider      == namespace.runtime_provider
    provenance.registry_platform == namespace.registry_platform
    provenance.external_id_type  == namespace.external_id_type == "open_id"
    provenance.binding_id     -> M03 ProviderBinding.binding_id (existing row)
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

try:
    from m03_registration.registry_resolver import RegistryNamespace
except ImportError:
    @dataclass(frozen=True)
    class RegistryNamespace:
        runtime_provider: str = "feishu"
        registry_platform: str = "Feishu"
        external_id_type: str = "open_id"
from xcsoa_runtime.auth import AuthenticatedEventEnvelope, ProviderBinding, Verdict, AccessDenied

REGISTRY_PLATFORM = "Feishu"
EXTERNAL_ID_TYPE = "open_id"

#: This module never writes registration state; the flag is asserted by tests.
CREATES_REGISTRATION_TABLE = False
CREATES_PERMISSION_SOURCE = False


class ProvenanceError(ValueError):
    pass


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass(frozen=True)
class HostProvenance:
    provider: str
    registry_platform: str
    tenant_id: str
    app_id: str
    binding_id: str
    binding_version: int
    capture_profile: str
    external_id_type: str
    mapping_ref: str
    mapping_version: int
    source_ref: str
    chat_id: str
    chat_type: str
    observed_at_ms: int

    def identity(self) -> dict:
        """The join columns; deliberately excludes time and chat scope."""
        return {"provider": self.provider,
                "registry_platform": self.registry_platform,
                "tenant_id": self.tenant_id, "app_id": self.app_id,
                "binding_id": self.binding_id,
                "binding_version": self.binding_version,
                "capture_profile": self.capture_profile,
                "external_id_type": self.external_id_type,
                "mapping_ref": self.mapping_ref,
                "mapping_version": self.mapping_version,
                "source_ref": self.source_ref}

    @property
    def join_key(self) -> str:
        return hashlib.sha256(_canonical(self.identity()).encode()).hexdigest()

    def to_dict(self) -> dict:
        return {**self.identity(), "chat_id": self.chat_id,
                "chat_type": self.chat_type,
                "observed_at_ms": self.observed_at_ms,
                "join_key": self.join_key}


def build_provenance(envelope, *, source_ref: str, namespace: RegistryNamespace,
                     observed_at_ms: int, chat_id: str | None = None,
                     chat_type: str | None = None) -> HostProvenance:
    """Project attested transport + Host configuration into one join record."""
    if not isinstance(envelope, AuthenticatedEventEnvelope):
        raise ProvenanceError("AUTHENTICATED_ENVELOPE_REQUIRED")
    binding = getattr(envelope, "binding", None)
    if not isinstance(binding, ProviderBinding):
        raise ProvenanceError("ORIGINAL_PROVIDER_BINDING_REQUIRED")
    if type(namespace) is not RegistryNamespace:
        raise ProvenanceError("EXPLICIT_REGISTRY_NAMESPACE_REQUIRED")
    if type(source_ref) is not str or not source_ref:
        raise ProvenanceError("SOURCE_REF_REQUIRED")
    if type(observed_at_ms) is not int or observed_at_ms < 0:
        raise ProvenanceError("OBSERVED_AT_REQUIRED")

    if binding.status != "ACTIVE":
        # Same ruling as the capture adapter: a non-active binding never reaches
        # a Host projection, so provenance can never legitimise it.
        raise AccessDenied("BINDING_NOT_ACTIVE", Verdict.DENY)
    if namespace.runtime_provider != binding.provider:
        raise ProvenanceError("REGISTRY_NAMESPACE_PROVIDER_MISMATCH")
    if namespace.registry_platform != REGISTRY_PLATFORM:
        raise ProvenanceError("REGISTRY_PLATFORM_UNSUPPORTED")
    if namespace.external_id_type != EXTERNAL_ID_TYPE:
        raise ProvenanceError("REGISTRY_EXTERNAL_ID_TYPE_UNSUPPORTED")

    resolved_chat = chat_id if chat_id is not None else getattr(envelope, "chat_id", None)
    resolved_type = chat_type if chat_type is not None else getattr(envelope, "chat_type", None)
    if type(resolved_chat) is not str or not resolved_chat:
        raise ProvenanceError("CHAT_ID_REQUIRED")

    return HostProvenance(
        provider=binding.provider, registry_platform=namespace.registry_platform,
        tenant_id=binding.tenant_id, app_id=binding.app_id,
        binding_id=binding.binding_id, binding_version=binding.version,
        capture_profile=binding.granted_scope_profile,
        external_id_type=namespace.external_id_type,
        mapping_ref=namespace.mapping_ref, mapping_version=namespace.mapping_version,
        source_ref=source_ref, chat_id=resolved_chat,
        chat_type=resolved_type or "UNKNOWN", observed_at_ms=observed_at_ms)


def assert_same_scope(left: HostProvenance, right: HostProvenance) -> None:
    """Two deliveries may share a scope only with an identical join key."""
    if left.join_key != right.join_key:
        raise ProvenanceError("PROVENANCE_SCOPE_MISMATCH")
