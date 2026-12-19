"""
XUANWU L1 — Feishu Message Resource Downloader (R4)

Flow
----
1. ``gate.authorize`` - M03-issued ``AuthContext`` only, before any SDK call.
2. carrier consistency check against the granted chat.
3. bytes fetched from the SDK into memory.
4. ``gate.reauthorize`` - staging fence, after acquisition.
5. bytes written to a **private staging** file (``Raw/.staging``), fsynced and
   hash-verified. Nothing is visible under ``Raw/scopes`` yet.
6. ``gate.verify_publish`` - publish fence, immediately before the link.
7. atomic no-clobber publish (``os.link`` / ``O_EXCL``), directory fsync.
8. ``gate.verify_publish`` again, **after** publication. A revocation observed
   here withdraws the publication's visibility and returns HOLD. The bytes stay
   on disk: since R6.1 no code path deletes anything under ``Raw/scopes``,
   because a path-based check-then-unlink cannot be made atomic and inode
   identity is reused.

Step 8 exists because two reads are not atomicity. The window that remains is
one ``link`` syscall between two owner queries; that is stated plainly rather
than papered over. A revocation seen on either side of the link keeps the result
at HOLD, and a revocation seen after the link leaves withdrawn bytes behind
rather than deleting them.

Storage scope is always the M03-bound chat id; nothing in this API accepts a
caller-supplied path or scope string.
"""
from dataclasses import dataclass, replace
import hashlib
import os
from typing import Optional
from urllib.parse import quote, urlsplit

from xcsoa_runtime.channels.feishu.message_resources.authorization_gate import SourceAuthorizationDenied
from xcsoa_runtime.channels.feishu.message_resources.authorization_gate import SourceAuthorizationGate
from xcsoa_runtime.channels.feishu.message_resources.authorization_gate import envelope_create_time_ms
from xcsoa_runtime.channels.feishu.message_resources.authorization_gate import storage_scope_for
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuResourceRef
from xcsoa_runtime.evidence.l1.raw_storage_contract import FileTooLargeError
from xcsoa_runtime.evidence.l1.raw_storage_contract import IntegrityVerificationError
from xcsoa_runtime.evidence.l1.raw_storage_contract import RawConflictError
from xcsoa_runtime.evidence.l1.raw_storage_contract import RawStorageError
from xcsoa_runtime.evidence.l1.raw_storage_contract import RawStorageManager


#: The only ingress shape whose byte count bounds the *read*. A transport that
#: hands over an already-materialised body cannot be bounded after the fact.
STREAMING_CAPABILITY = "CHUNKED"
BUFFERED_CAPABILITY = "BUFFERED_BY_TRANSPORT"

#: One chunk, not one body: the reader's peak is the cap plus this.
INGRESS_CHUNK_BYTES = 64 * 1024

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_PROXY_VARIABLES = ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
                    "HTTP_PROXY", "http_proxy")
_DEFAULT_PORTS = {"https": 443, "http": 80}


class BoundedIngressHold(RuntimeError):
    """A bounded read refused, by name.

    Never a partial answer and never a shrunk body: the caller decides what a
    refusal means, and the only safe reading is "no bytes were verified".
    """

    def __init__(self, reason_code, *, detail=""):
        super().__init__(str(reason_code))
        self.reason_code = str(reason_code)
        self.detail = str(detail)


def _origin_of(url, base=None):
    """``(scheme, host, port)`` for an absolute URL; relative to ``base`` if any."""
    split = urlsplit(url if base is None else url if "//" in url else base.rsplit("/", 1)[0] + "/" + url)
    scheme = (split.scheme or "").lower()
    host = (split.hostname or "").lower()
    if not scheme or not host:
        raise BoundedIngressHold("REDIRECT_LOCATION_INVALID", detail=url[:80])
    try:
        port = split.port
    except ValueError:
        raise BoundedIngressHold("REDIRECT_LOCATION_INVALID", detail=url[:80]) from None
    return (scheme, host, port if port is not None else _DEFAULT_PORTS.get(scheme))


@dataclass(frozen=True)
class IngressPolicy:
    """The three limits an outbound read needs, all of them named by the caller.

    ``max_bytes`` is a memory bound, not a post-hoc filter. ``authorized_origin``
    is the single origin this read may touch: a redirect elsewhere is refused
    rather than followed, because following it would replay the caller's
    credentials to a host the operator never approved.
    """

    max_bytes: int
    authorized_origin: tuple
    max_redirects: int = 0
    allow_same_origin_redirect: bool = True
    idle_timeout_s: float = 30.0
    #: ``False`` means the process environment is not a configuration source:
    #: an inherited ``HTTPS_PROXY`` refuses the read instead of being used.
    trust_env: bool = False
    chunk_bytes: int = INGRESS_CHUNK_BYTES

    def __post_init__(self):
        if type(self.max_bytes) is not int or not 1 <= self.max_bytes <= 100_000_000:
            raise ValueError("EXPLICIT_INGRESS_BYTE_LIMIT_REQUIRED")
        if (type(self.authorized_origin) is not tuple or len(self.authorized_origin) != 3
                or not all(isinstance(part, (str, int)) and not isinstance(part, bool)
                           for part in self.authorized_origin)):
            raise ValueError("EXPLICIT_AUTHORIZED_ORIGIN_REQUIRED")
        if type(self.max_redirects) is not int or not 0 <= self.max_redirects <= 5:
            raise ValueError("EXPLICIT_REDIRECT_BUDGET_REQUIRED")
        if type(self.idle_timeout_s) not in (int, float) or self.idle_timeout_s <= 0:
            raise ValueError("EXPLICIT_IDLE_TIMEOUT_REQUIRED")
        if type(self.chunk_bytes) is not int or not 1 <= self.chunk_bytes <= 8 * 1024 * 1024:
            raise ValueError("EXPLICIT_CHUNK_SIZE_REQUIRED")


@dataclass(frozen=True)
class BoundedBody:
    """What a bounded read actually consumed - measured, not estimated."""

    content: bytes
    content_sha256: str
    byte_size: int
    chunks: int
    peak_buffer: int
    declared_length: object
    redirects: tuple
    trust_env: bool
    proxy_source: str


def _proxy_source(policy, environ):
    present = [name for name in _PROXY_VARIABLES if (environ or {}).get(name)]
    if not present:
        return "NONE"
    if not policy.trust_env:
        raise BoundedIngressHold("ENVIRONMENT_PROXY_NOT_ALLOWED",
                                 detail=",".join(sorted(present)))
    return "ENVIRONMENT_AS_AUTHORIZED_BY_POLICY"


def _close(response):
    closer = getattr(response, "close", None)
    if callable(closer):
        try:
            closer()
        except Exception:
            pass


def _header(response, name):
    headers = getattr(response, "headers", None) or {}
    for key, value in headers.items():
        if str(key).lower() == name:
            return value
    return None


def read_bounded(ingress, url, *, policy, expected_sha256=None, environ=None):
    """Read one body under ``policy``, or refuse before holding the excess.

    The loop is deliberately the only place that accumulates bytes, and it
    accumulates at most ``policy.max_bytes``: the chunk that would cross the cap
    is counted and dropped, never appended and then trimmed.
    """
    capability = getattr(ingress, "capability", STREAMING_CAPABILITY)
    if capability != STREAMING_CAPABILITY:
        # A transport that buffered the body already spent the memory this cap
        # exists to bound. Naming it beats "verifying" a body that is in RAM.
        raise BoundedIngressHold("SDK_FULL_BODY_MATERIALISED_IN_TRANSPORT",
                                 detail=str(capability))
    proxy_source = _proxy_source(policy, os.environ if environ is None else environ)
    target = url
    try:
        _origin_of(target)
    except BoundedIngressHold:
        raise BoundedIngressHold("INGRESS_URL_INVALID", detail=str(url)[:80]) from None
    if _origin_of(target) != tuple(policy.authorized_origin):
        raise BoundedIngressHold("UNAUTHORIZED_INGRESS_ORIGIN",
                                 detail=str(_origin_of(target)))

    response = None
    buffer = bytearray()
    chunks = 0
    peak = 0
    redirects = []
    declared = None
    try:
        while True:
            try:
                response = ingress.open(target)
            except BoundedIngressHold:
                raise
            except Exception as exc:
                raise BoundedIngressHold("INGRESS_UNAVAILABLE",
                                         detail=type(exc).__name__) from None
            if getattr(response, "capability", STREAMING_CAPABILITY) != STREAMING_CAPABILITY:
                # A response that is already a buffer has spent the memory.
                raise BoundedIngressHold("SDK_FULL_BODY_MATERIALISED_IN_TRANSPORT",
                                         detail=str(response.capability))
            try:
                status = int(getattr(response, "status", 0) or 0)
            except (TypeError, ValueError):
                raise BoundedIngressHold("INGRESS_STATUS_INVALID") from None
            if 300 <= status < 400:
                if status not in _REDIRECT_STATUSES:
                    raise BoundedIngressHold("UNKNOWN_REDIRECT_STATUS_REFUSED",
                                             detail=str(status))
                location = _header(response, "location")
                if not location:
                    raise BoundedIngressHold("UNKNOWN_REDIRECT_STATUS_REFUSED",
                                             detail="no location")
                claimed = _header(response, "content-length")
                if claimed is not None and str(claimed).strip() not in ("", "0"):
                    # A redirect carries no body we asked for. Reading past it
                    # would mean trusting the hop it just refused.
                    raise BoundedIngressHold("REDIRECT_WITH_BODY",
                                             detail=str(claimed))
                if len(redirects) >= policy.max_redirects:
                    raise BoundedIngressHold("REDIRECT_LIMIT_EXCEEDED",
                                             detail=str(policy.max_redirects))
                if not policy.allow_same_origin_redirect:
                    raise BoundedIngressHold("REDIRECT_NOT_ALLOWED")
                origin = _origin_of(location, base=target)
                if origin != tuple(policy.authorized_origin):
                    raise BoundedIngressHold("CROSS_ORIGIN_REDIRECT_REFUSED",
                                             detail="%s:%s" % (origin[1], origin[2]))
                _close(response)
                response = None
                redirects.append(origin)
                target = location if "//" in location else target.rsplit("/", 1)[0] + "/" + location
                continue
            if not 200 <= status < 300:
                raise BoundedIngressHold("INGRESS_STATUS_REFUSED", detail=str(status))
            break

        claimed = _header(response, "content-length")
        if claimed is not None:
            try:
                declared = int(str(claimed).strip())
            except ValueError:
                raise BoundedIngressHold("DECLARED_LENGTH_INVALID",
                                         detail=str(claimed)[:40]) from None
            if declared < 0:
                raise BoundedIngressHold("DECLARED_LENGTH_INVALID",
                                         detail=str(claimed)[:40])
            if declared > policy.max_bytes:
                # Refused before the first read: the claim is not a capacity.
                raise BoundedIngressHold("DECLARED_LENGTH_EXCEEDS_CAP",
                                         detail="%s>%s" % (declared, policy.max_bytes))

        while True:
            # Ask for one byte past the remaining budget, never for a whole
            # caller-supplied chunk: ``chunk_bytes`` is set by the caller and may
            # exceed ``max_bytes`` (up to 8 MiB against a 1 KiB cap), while the
            # cap was previously checked only *after* that many bytes were in
            # hand. One extra byte is all it takes to detect the overflow.
            try:
                piece = response.read_chunk(
                    min(policy.chunk_bytes, policy.max_bytes - len(buffer) + 1))
            except (TimeoutError, OSError) as exc:
                raise BoundedIngressHold(
                    "INGRESS_IDLE_TIMEOUT" if isinstance(exc, TimeoutError)
                    else "INGRESS_READ_FAILED", detail=type(exc).__name__) from None
            except Exception as exc:
                raise BoundedIngressHold("INGRESS_READ_FAILED",
                                         detail=type(exc).__name__) from None
            if not piece:
                break
            if type(piece) is not bytes:
                raise BoundedIngressHold("INGRESS_READ_FAILED", detail="non-bytes chunk")
            chunks += 1
            if len(buffer) + len(piece) > policy.max_bytes:
                raise BoundedIngressHold("BODY_EXCEEDS_CAP",
                                         detail="%d+%d>%d" % (len(buffer), len(piece),
                                                              policy.max_bytes))
            buffer.extend(piece)
            peak = max(peak, len(buffer))
        if not buffer:
            raise BoundedIngressHold("INGRESS_BODY_EMPTY")
        if declared is not None and len(buffer) != declared:
            raise BoundedIngressHold("INGRESS_LENGTH_MISMATCH")
    finally:
        if response is not None:
            _close(response)

    content = bytes(buffer)
    digest = hashlib.sha256(content).hexdigest()
    if expected_sha256 is not None and expected_sha256 != digest:
        raise BoundedIngressHold("INTEGRITY_MISMATCH",
                                 detail="%s!=%s" % (expected_sha256[:12], digest[:12]))
    return BoundedBody(content=content, content_sha256=digest, byte_size=len(content),
                       chunks=chunks, peak_buffer=peak, declared_length=declared,
                       redirects=tuple(redirects), trust_env=policy.trust_env,
                       proxy_source=proxy_source)



def resource_url(message_id, file_key, resource_type):
    return ('https://open.feishu.cn/open-apis/im/v1/messages/' + quote(message_id, safe='')
            + '/resources/' + quote(file_key, safe='') + '?type=' + quote(resource_type, safe=''))


class FeishuResourceDownloader:
    """Downloads message resources under an M03-issued auth context."""

    def __init__(self, raw_storage_manager: RawStorageManager, sdk_driver=None, *,
                 gate: Optional[SourceAuthorizationGate] = None):
        if not isinstance(raw_storage_manager, RawStorageManager):
            raise ValueError("EXPLICIT_RAW_STORAGE_MANAGER_REQUIRED")
        if gate is not None and not isinstance(gate, SourceAuthorizationGate):
            raise ValueError("EXPLICIT_M03_SOURCE_AUTHORIZATION_GATE_REQUIRED")
        self.storage = raw_storage_manager
        self.driver = sdk_driver
        # An absent gate is NOT an absent check: every download is refused below.
        self.gate = gate
        # No caller-supplied retention hook: whether an object may be physically
        # cleaned up is decided by the storage owner's own ledger, not by a
        # callback this constructor could be handed with ``None``.
        #: Result data of the most recent publish (not authority; the claim in
        #: it is resolved against the storage owner's ledger).
        self.last_publication = None
        #: Measured facts of the most recent bounded ingress read (not authority).
        self.last_ingress = None

    # -- internal helpers -------------------------------------------------
    def _denied(self, resource, code):
        return resource.with_download_result(
            state="ACCESS_DENIED", error_code=code, retryable=False)

    def _hold(self, resource, code):
        return resource.with_download_result(
            state="CONFLICT_HOLD", error_code=code, retryable=False)

    def _carrier_matches_scope(self, resource, chat_id):
        """Platform-side consistency check; a failure is closed, never ignored."""
        if self.driver is None or not hasattr(self.driver, "get_message"):
            return True, ""
        try:
            msg_resp = self.driver.get_message(resource.carrier_message_id)
        except Exception:
            return False, "CARRIER_LOOKUP_FAILED"
        if msg_resp is None:
            return False, "CARRIER_LOOKUP_EMPTY"
        if msg_resp.status_code != 200 or not msg_resp.item:
            return False, f"CARRIER_UNAVAILABLE:{getattr(msg_resp, 'status_code', 'UNKNOWN')}"
        msg_chat = msg_resp.item.get("chat_id")
        if msg_chat != chat_id:
            return False, f"CARRIER_CHAT_MISMATCH:{msg_chat}"
        return True, ""

    # -- public -----------------------------------------------------------
    def download_resource(
        self,
        resource: FeishuResourceRef,
        *,
        context,
        expected_sha256: Optional[str] = None,
    ) -> FeishuResourceRef:
        transport = getattr(self.driver, 'stream_transport', None)
        if transport is not None:
            policy = IngressPolicy(max_bytes=self.driver.max_resource_bytes,
                authorized_origin=('https', 'open.feishu.cn', 443), allow_same_origin_redirect=False)
            return self.download_resource_streamed(resource, context=context, ingress=transport,
                policy=policy, expected_sha256=expected_sha256,
                environ={} if transport.session.trust_env is False else None)
        # A real SDK body is already materialized. Compatibility drivers used in
        # isolated codec tests may retain their explicitly buffered interface.
        from .feishu_sdk_adapter import FeishuSDKDriver
        if isinstance(self.driver, FeishuSDKDriver) and getattr(self.driver.client, 'isolation_mode', None) != 'LOCAL_SYNTHETIC_ONLY':
            return resource.with_download_result(state='UNAVAILABLE',
                error_code='BOUNDED_SDK_TRANSPORT_REQUIRED', retryable=False)
        # 1. Trusted authorisation, before any SDK call.
        if self.gate is None:
            return self._denied(resource, "SOURCE_AUTHORIZATION_DENIED:M03_GATE_NOT_CONFIGURED")
        try:
            grant = self.gate.authorize(
                context,
                message_id=resource.carrier_message_id,
                file_key=resource.file_key,
                resource_type=resource.resource_type,
            )
        except SourceAuthorizationDenied as exc:
            return self._denied(resource, f"SOURCE_AUTHORIZATION_DENIED:{exc.reason_code}")

        # 2. Platform consistency of the carrier message.
        ok, reason = self._carrier_matches_scope(resource, grant.chat_id)
        if not ok:
            return self._denied(resource, reason)

        # 3. Deterministic storage path from owner-bound identifiers only.
        event_time_ms = envelope_create_time_ms(context) or grant.checked_at
        try:
            target_path = self.storage.resolve_attachment_path(
                scope_id=storage_scope_for(grant),
                event_time_ms=event_time_ms,
                message_id=resource.carrier_message_id,
                file_key=resource.file_key,
                file_name=resource.file_name,
            )
        except RawStorageError as exc:
            return self._denied(resource, f"STORAGE_PATH_REJECTED: {exc}")

        if self.driver is None:
            return resource.with_download_result(
                state="UNAVAILABLE", error_code="SDK_DRIVER_NOT_CONFIGURED", retryable=True)

        resp = self.driver.get_message_resource(
            message_id=resource.carrier_message_id,
            file_key=resource.file_key,
            resource_type=resource.resource_type,
        )

        if resp.status_code != 200 or resp.content is None:
            return self._map_transport_failure(resource, resp)

        # 4. Staging fence: re-query the owner after acquisition.
        try:
            self.gate.reauthorize(grant, context)
        except SourceAuthorizationDenied as exc:
            return self._denied(resource, f"SOURCE_AUTHORIZATION_DENIED:{exc.reason_code}")

        # 5-9. Staging, publication fence, atomic no-clobber link and the
        #      closing fence are shared with the streaming entry: one publish
        #      path, so the two ingresses cannot drift apart.
        return self._publish_bytes(resource, context, grant, target_path,
                                   resp.content, resp.mime_type, expected_sha256)

    def download_resource_streamed(
        self,
        resource: FeishuResourceRef,
        *,
        context,
        ingress,
        policy: IngressPolicy,
        expected_sha256: Optional[str] = None,
        environ=None,
    ) -> FeishuResourceRef:
        """Download through a bounded streaming ingress, or refuse by name.

        Steps 1-3 are the same M03 admission, carrier check and owner-bound path
        as ``download_resource``. Step 4 is the difference that matters: the body
        is read under ``policy`` and refused *before* it can grow past the cap, so
        a failing read never reaches staging, publication or a Raw commit. The
        refusal is reported as ``UNAVAILABLE`` with the ingress reason code, never
        as a partial resource.
        """
        if self.gate is None:
            return self._denied(resource, "SOURCE_AUTHORIZATION_DENIED:M03_GATE_NOT_CONFIGURED")
        try:
            grant = self.gate.authorize(
                context,
                message_id=resource.carrier_message_id,
                file_key=resource.file_key,
                resource_type=resource.resource_type,
            )
        except SourceAuthorizationDenied as exc:
            return self._denied(resource, f"SOURCE_AUTHORIZATION_DENIED:{exc.reason_code}")

        ok, reason = self._carrier_matches_scope(resource, grant.chat_id)
        if not ok:
            return self._denied(resource, reason)

        event_time_ms = envelope_create_time_ms(context) or grant.checked_at
        try:
            target_path = self.storage.resolve_attachment_path(
                scope_id=storage_scope_for(grant),
                event_time_ms=event_time_ms,
                message_id=resource.carrier_message_id,
                file_key=resource.file_key,
                file_name=resource.file_name,
            )
        except RawStorageError as exc:
            return self._denied(resource, f"STORAGE_PATH_REJECTED: {exc}")

        try:
            body = read_bounded(ingress, self._ingress_url(resource), policy=policy,
                                expected_sha256=expected_sha256, environ=environ)
        except BoundedIngressHold as refusal:
            # Nothing was staged, published or committed. The error code carries
            # the reason, so a caller can tell "too large" from "redirected".
            return resource.with_download_result(
                state="UNAVAILABLE",
                error_code="BOUNDED_INGRESS_REFUSED:%s" % refusal.reason_code,
                retryable=refusal.reason_code in ("INGRESS_UNAVAILABLE",
                                                  "INGRESS_IDLE_TIMEOUT"))

        try:
            self.gate.reauthorize(grant, context)
        except SourceAuthorizationDenied as exc:
            return self._denied(resource, f"SOURCE_AUTHORIZATION_DENIED:{exc.reason_code}")

        result = self._publish_bytes(resource, context, grant, target_path,
                                     body.content, None, expected_sha256)
        if result.download_state == "DOWNLOADED_VERIFIED":
            # The measured ingress facts travel with the result rather than being
            # asserted in a log: chunk count, peak buffer and redirects are what
            # "bounded" means here. The published size/hash must equal them.
            self.last_ingress = dict(byte_size=body.byte_size, chunks=body.chunks,
                                     peak_buffer=body.peak_buffer,
                                     declared_length=body.declared_length,
                                     redirects=list(body.redirects),
                                     trust_env=body.trust_env,
                                     proxy_source=body.proxy_source,
                                     capability=STREAMING_CAPABILITY)
        return result

    @staticmethod
    def _ingress_url(resource):
        """The resource endpoint this read is allowed to touch.

        Kept in one place so the origin checked by ``IngressPolicy`` and the URL
        actually opened cannot diverge.
        """
        return resource_url(resource.carrier_message_id, resource.file_key, resource.resource_type)

    def _publish_bytes(self, resource, context, grant, target_path,
                      content, mime, expected_sha256):
        """One publication path for a body that is already bounded.

        Both entries reach this only after their own ingress discipline has
        produced bytes within its cap; nothing here re-reads a source.
        """
        # 5. Persist into private staging only.
        try:
            staged = self.storage.stage_bytes(
                raw_bytes=content, expected_sha256=expected_sha256)
        except FileTooLargeError:
            return resource.with_download_result(
                state="UNAVAILABLE", error_code="FILE_EXCEEDS_100MB_LIMIT", retryable=False)
        except IntegrityVerificationError as exc:
            return resource.with_download_result(
                state="UNAVAILABLE", error_code=f"INTEGRITY_MISMATCH: {exc}", retryable=True)
        except RawStorageError as exc:
            return resource.with_download_result(
                state="UNAVAILABLE", error_code=f"STAGING_WRITE_ERROR: {exc}", retryable=True)

        try:
            # 6. Publish fence, immediately before the atomic link. An explicit
            #    denial is ACCESS_DENIED; CONFLICT_HOLD stays reserved for
            #    storage-level conflicts.
            try:
                self.gate.verify_publish(grant, context)
            except SourceAuthorizationDenied as exc:
                return self._denied(
                    resource, f"SOURCE_AUTHORIZATION_DENIED:{exc.reason_code}")

            # 7. Atomic no-clobber publication. The StorageRef id travels on
            #    the staged object so historical publish wrappers that take only
            #    (staged, target_path) keep working.
            staged = replace(staged, storage_ref_id=self.storage.storage_ref_id(
                grant.chat_id, resource.carrier_message_id,
                resource.file_key, staged.sha256, resource.resource_type))
            try:
                publication = self.storage.publish_staged(staged, target_path)
            except RawConflictError as exc:
                return self._hold(resource, f"STORAGE_REF_CONFLICT: {exc.storage_ref}")
            except IntegrityVerificationError as exc:
                return resource.with_download_result(
                    state="UNAVAILABLE", error_code=f"INTEGRITY_MISMATCH: {exc}", retryable=True)
            except RawStorageError as exc:
                return resource.with_download_result(
                    state="UNAVAILABLE", error_code=f"STORAGE_WRITE_ERROR: {exc}", retryable=True)
            self.last_publication = publication

            # 8. Construct the public result from owner-derived values *before*
            #    the last owner query, so no storage call (and therefore no
            #    revocation hook that a storage call could trigger) runs after
            #    the final check. R6.3 ``B-R62-N5``: the previous order called
            #    ``storage_ref_id`` after the last ``verify_publish``, so a
            #    revocation during result construction still returned
            #    DOWNLOADED_VERIFIED.
            result = resource.with_download_result(
                state="DOWNLOADED_VERIFIED",
                local_path=target_path,
                byte_size=publication.size,
                sha256=publication.sha256,
                mime=mime or "application/octet-stream",
                retryable=False,
                storage_ref_id=self.storage.storage_ref_id(
                    grant.chat_id, resource.carrier_message_id,
                    resource.file_key, publication.sha256,
                    resource.resource_type),
            )

            # 9. Final publish fence. A revocation observed here withdraws the
            #    publication's visibility. It never removes bytes: R6.1 stopped
            #    deleting published Raw because neither (st_dev, st_ino) nor a
            #    SHA256 re-read can prove the path still names the object this
            #    call created, and check-then-unlink is not atomic.
            #
            #    The remaining window is the ``return`` itself: this is the last
            #    owner query, but without an M03 Governance Lease that spans
            #    "check -> return -> consumer release" a cross-process
            #    revocation can still land after it. That is tracked as
            #    CROSS_OWNER_AUTHORIZATION_FENCE_HOLD, not claimed as fixed.
            try:
                self.gate.verify_publish(grant, context)
            except SourceAuthorizationDenied as exc:
                withdrawn = (publication.claim is not None
                             and bool(self.storage.revoke_publication(publication)))
                suffix = (":VISIBILITY_WITHDRAWN_BYTES_RETAINED" if withdrawn
                          else ":EXISTING_ORIGINAL_PRESERVED")
                return self._denied(
                    resource, f"SOURCE_AUTHORIZATION_DENIED:{exc.reason_code}{suffix}")

            return result
        finally:
            self.storage.discard_staged(staged)

    @staticmethod
    def _map_transport_failure(resource, resp):
        code = getattr(resp, "error_code", None)
        if resp.status_code == 403:
            return resource.with_download_result(
                state="ACCESS_DENIED", error_code=code or "PERMISSION_DENIED_BY_PLATFORM",
                retryable=False)
        if resp.status_code == 404:
            return resource.with_download_result(
                state="UNAVAILABLE", error_code=code or "RESOURCE_NOT_FOUND", retryable=False)
        if resp.status_code in (429, 500, 502, 503, 504):
            return resource.with_download_result(
                state="UNAVAILABLE", error_code=code or "RATE_LIMIT_OR_SERVICE_ERROR",
                retryable=True)
        return resource.with_download_result(
            state="UNKNOWN", error_code=code or f"HTTP_{resp.status_code}",
            retryable=bool(getattr(resp, "retryable", False)))
