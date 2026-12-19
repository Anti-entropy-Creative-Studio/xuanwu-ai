"""
XUANWU L1 — Feishu Message Discovery & Thread Assembler (R4)

Two things changed relative to R3, both forced by the second-layer review:

1. **No SDK read before authorisation.** ``get_message`` resolves the message's
   chat from a trusted source - the M03 ``AuthContext`` envelope, or an explicit
   metadata-only ``MessageScopeResolver`` - and then authorises that chat, all
   before ``driver.get_message`` is touched. When neither exists the call fails
   with ``ScopeUnresolvedError`` and the SDK counter stays at zero.

2. **``authorized_chats`` is no longer a grant.** It is retained only as a
   *declared chat inventory* used to distinguish "the host never declared this
   chat" (``UnboundChatError``) from "the host declared it but supplied no
   trusted grant" (an explicitly denied, empty page). It never authorises a
   read. The only two authority sources are an M03 ``SourceAuthorizationGate``
   with a real ``AuthContext``, or a legacy host callable used by synthetic
   tests, which labels every result ``LEGACY_HOST_CALLABLE``.

Thread roots follow the same discipline: a message is a root only when the
platform says so - the thread container's own message id - or when the declared
``root_id`` resolves to a message that is itself rootless and in the same chat.
An absent ``root_id`` is *not* evidence, and multiple conflicting roots are
reported as ``ROOT_AMBIGUOUS`` rather than silently picking one.
"""
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from xcsoa_runtime.channels.feishu.message_resources.authorization_gate import SourceAuthorizationDenied
from xcsoa_runtime.channels.feishu.message_resources.authorization_gate import SourceAuthorizationGate
from xcsoa_runtime.channels.feishu.message_resources.content_parser import parse_message_content
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuRawMessage
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuResourceRef
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuThread
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import PageResult


class FeishuDiscoveryError(Exception):
    pass


class UnboundChatError(FeishuDiscoveryError):
    pass


class CrossChatThreadMismatchError(FeishuDiscoveryError):
    pass


class ScopeUnresolvedError(FeishuDiscoveryError):
    """The message -> chat mapping could not be established without reading SDK."""


class ReadAuthorizationRequired(FeishuDiscoveryError):
    """A gate is configured but no AuthContext was supplied for this read."""


READ_BASIS_M03 = "M03_AUTHORITY"
READ_BASIS_LEGACY = "LEGACY_HOST_CALLABLE"
READ_BASIS_NONE = "NO_TRUSTED_AUTHORITY"

DENIED_PAGE_STATE = "DENIED_NO_TRUSTED_AUTHORITY"


class MessageScopeResolver:
    """Contract for a trusted, metadata-only ``message_id -> chat_id`` resolver.

    Implementations must answer from a source that is already authenticated
    (an index built from signed envelopes, an owner-side metadata table, ...).
    They must never call the Feishu SDK, otherwise the caller is back to reading
    the message before it knows whether it may.
    """
    synthetic_only = True
    kind = "ABSTRACT"

    def resolve(self, message_id: str) -> str:
        raise NotImplementedError


class StaticScopeResolver(MessageScopeResolver):
    """Synthetic resolver over an explicit map. Offline tests only."""

    kind = "STATIC_SYNTHETIC"

    def __init__(self, mapping: Dict[str, str]):
        self._mapping = dict(mapping)

    def resolve(self, message_id: str) -> str:
        if message_id not in self._mapping:
            raise ScopeUnresolvedError(f"MESSAGE_SCOPE_UNRESOLVED: {message_id}")
        return self._mapping[message_id]


class FeishuMessageDiscovery:
    """Read facade over the Feishu IM API with pre-read authorisation."""

    synthetic_only = True

    def __init__(
        self,
        sdk_driver,
        *,
        gate: Optional[SourceAuthorizationGate] = None,
        authorizer: Optional[Callable[[str], bool]] = None,
        authorized_chats: Optional[Set[str]] = None,
        scope_resolver: Optional[MessageScopeResolver] = None,
    ):
        self.driver = sdk_driver
        self.gate = gate
        self.authorizer = authorizer
        # Retired as a grant. Kept as a declared inventory for error semantics
        # and for audit, never consulted to permit a read.
        self.declared_chats = frozenset(authorized_chats or ())
        self.scope_resolver = scope_resolver
        self.last_read_basis = READ_BASIS_NONE

    @staticmethod
    def _history_page(resp, chat_id, thread_id=None):
        excluded = getattr(resp, "excluded_rows", ())
        page = getattr(resp, "page_provenance", None)
        for row in excluded:
            if row.chat_id != chat_id:
                raise CrossChatThreadMismatchError("EXCLUDED_HISTORY_ROW_CROSS_CHAT")
            if thread_id and row.thread_id and row.thread_id != thread_id:
                raise FeishuDiscoveryError("EXCLUDED_HISTORY_ROW_CROSS_THREAD")
        return excluded, page

    # -- authority ---------------------------------------------------------
    def has_trusted_authority(self) -> bool:
        return self.gate is not None or self.authorizer is not None

    def _authorize_read(self, chat_id: str, context) -> str:
        """Authorise one read of ``chat_id``; raises on every negative path."""
        if not chat_id:
            raise UnboundChatError("CHAT_ID_REQUIRED")

        if self.gate is not None:
            if context is None:
                raise ReadAuthorizationRequired("M03_CONTEXT_REQUIRED")
            if getattr(context, "conversation_ref", None) != chat_id:
                # Authorising chat A and then reading chat B is scope confusion.
                raise UnboundChatError(f"CHAT_SCOPE_MISMATCH: {chat_id}")
            try:
                self.gate.authorize_read(context)
            except SourceAuthorizationDenied as exc:
                raise UnboundChatError(f"READ_DENIED:{exc.reason_code}") from None
            self.last_read_basis = READ_BASIS_M03
            return READ_BASIS_M03

        if self.authorizer is not None:
            try:
                allowed = self.authorizer(chat_id) is True
            except Exception:
                raise UnboundChatError("AUTHORIZER_FAILED") from None
            if not allowed:
                raise UnboundChatError(f"CHAT_AUTHORIZATION_DENIED_BY_POLICY: {chat_id}")
            self.last_read_basis = READ_BASIS_LEGACY
            return READ_BASIS_LEGACY

        raise UnboundChatError("NO_TRUSTED_READ_AUTHORITY")

    def _declared_only(self, chat_id: str) -> bool:
        """True when the chat is declared but no trusted grant exists for it."""
        return (self.gate is None and self.authorizer is None
                and chat_id in self.declared_chats)

    def _verify_transport_origin(self, chat_id: str) -> None:
        """``parse_event`` reads no SDK data, so this is only a sanity check."""
        if self.gate is None and self.authorizer is None and not self.declared_chats:
            raise UnboundChatError("NO_TRUSTED_READ_AUTHORITY")
        if self.authorizer is not None:
            try:
                if not self.authorizer(chat_id):
                    raise UnboundChatError(
                        f"CHAT_AUTHORIZATION_DENIED_BY_POLICY: {chat_id}")
            except UnboundChatError:
                raise
            except Exception:
                raise UnboundChatError("AUTHORIZER_FAILED") from None
            return
        if self.declared_chats and chat_id not in self.declared_chats:
            raise UnboundChatError(f"CHAT_NOT_BOUND_OR_AUTHORIZED: {chat_id}")

    # -- read entry points -------------------------------------------------
    def get_chat_history(
        self,
        chat_id: str,
        *,
        page_size: int = 20,
        page_token: Optional[str] = None,
        sort_type: str = "ByCreateTimeAsc",
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        token: Optional[str] = None,
        context=None,
    ) -> PageResult:
        """Paginated chat history. Zero SDK calls without a trusted grant."""
        try:
            self._authorize_read(chat_id, context)
        except UnboundChatError:
            if self._declared_only(chat_id):
                # Declared but unprovable: an explicit empty page, not a silent
                # "no messages" and not an SDK call.
                return PageResult(items=(), has_more=False, page_token=None,
                                  authorization_state=DENIED_PAGE_STATE, coverage="PARTIAL")
            raise

        resp = self.driver.list_messages(
            container_id_type="chat",
            container_id=chat_id,
            page_size=page_size,
            page_token=page_token,
            sort_type=sort_type,
            start_time=start_time,
            end_time=end_time,
            token=token,
        )

        if resp.status_code != 200:
            raise FeishuDiscoveryError(
                f"LIST_MESSAGES_FAILED: status={resp.status_code}, err={resp.error_code}")

        excluded, page = self._history_page(resp, chat_id)

        messages: List[FeishuRawMessage] = []
        for raw_item in resp.items:
            msg = self._build_raw_message(raw_item, fallback_chat_id=chat_id)
            if msg.chat_id != chat_id:
                raise CrossChatThreadMismatchError(
                    f"Chat history for {chat_id} returned message in {msg.chat_id}")
            messages.append(msg)

        self._authorize_read(chat_id, context)

        return PageResult(items=tuple(messages), has_more=resp.has_more,
                          page_token=resp.page_token, coverage=getattr(resp, "coverage", "COMPLETE"),
                          excluded_rows=tuple(excluded), page_provenance=page)

    def get_thread_messages(
        self,
        chat_id: str,
        thread_id: str,
        *,
        page_size: int = 50,
        page_token: Optional[str] = None,
        max_pages: int = 50,
        max_messages: int = 1000,
        token: Optional[str] = None,
        context=None,
    ) -> FeishuThread:
        """Full thread read with platform-faithful root and coverage reporting."""
        self._authorize_read(chat_id, context)

        if (type(max_pages) is not int or not 1 <= max_pages <= 1000
                or type(max_messages) is not int or not 1 <= max_messages <= 100_000):
            raise ValueError("BOUNDED_THREAD_LIMITS_REQUIRED")

        raw_messages: List[FeishuRawMessage] = []
        current_page_token = page_token
        page_count = 0
        has_more = True
        coverage = "PARTIAL" if page_token else "COMPLETE"
        missing_report = "PAGINATION_STARTED_FROM_CURSOR" if page_token else None
        seen_page_tokens: Set[str] = set()
        by_id = {}
        history_pages, excluded_rows = [], []

        while has_more and page_count < max_pages and len(raw_messages) < max_messages:
            page_count += 1
            if current_page_token:
                if current_page_token in seen_page_tokens:
                    coverage = "PARTIAL"
                    missing_report = f"LOOP_DETECTED_ON_TOKEN_{current_page_token}"
                    break
                seen_page_tokens.add(current_page_token)

            self._authorize_read(chat_id, context)
            resp = self.driver.list_messages(
                container_id_type="thread",
                container_id=thread_id,
                page_size=page_size,
                page_token=current_page_token,
                sort_type="ByCreateTimeAsc",
                token=token,
            )
            self._authorize_read(chat_id, context)

            if resp.status_code != 200:
                if page_count == 1:
                    raise FeishuDiscoveryError(
                        f"GET_THREAD_FAILED: status={resp.status_code}, err={resp.error_code}")
                coverage = "PARTIAL"
                missing_report = f"PAGINATION_FETCH_ERROR_PAGE_{page_count}: status={resp.status_code}"
                break

            excluded, page = self._history_page(resp, chat_id, thread_id)
            if page is not None:
                history_pages.append(page)
            excluded_rows.extend(excluded)
            if any(row.message_id in by_id for row in excluded):
                raise FeishuDiscoveryError("MEMBER_HISTORY_CONFLICTING_SENDER_IDENTITIES")
            excluded_ids = {row.message_id for row in excluded_rows}

            for raw_item in resp.items:
                msg = self._build_raw_message(raw_item, fallback_chat_id=chat_id)
                if msg.message_id in excluded_ids:
                    raise FeishuDiscoveryError("MEMBER_HISTORY_CONFLICTING_SENDER_IDENTITIES")
                if msg.chat_id != chat_id:
                    raise CrossChatThreadMismatchError(
                        f"Thread {thread_id} claims chat {msg.chat_id} but expected {chat_id}")
                if msg.thread_id and msg.thread_id != thread_id:
                    raise FeishuDiscoveryError("THREAD_SCOPE_MISMATCH")
                if msg.message_id in by_id:
                    if by_id[msg.message_id] != msg:
                        coverage = "PARTIAL"
                        missing_report = "CONFLICTING_MESSAGE_VERSIONS"
                    continue
                if len(raw_messages) >= max_messages:
                    coverage = "PARTIAL"
                    missing_report = "PAGINATION_MESSAGE_LIMIT_REACHED"
                    break
                by_id[msg.message_id] = msg
                raw_messages.append(msg)

            has_more = bool(resp.has_more)
            current_page_token = resp.page_token
            if missing_report == "CONFLICTING_MESSAGE_VERSIONS":
                break
            if has_more and not current_page_token:
                coverage = "PARTIAL"
                missing_report = "PAGINATION_NEXT_TOKEN_MISSING"
                break

        if has_more and missing_report is None:
            coverage = "PARTIAL"
            missing_report = f"PAGINATION_LIMIT_REACHED_PAGES_{page_count}"

        self._authorize_read(chat_id, context)
        root_message, root_state, root_gap = self._resolve_root(
            raw_messages, chat_id, thread_id, token=token,
            excluded_message_ids={row.message_id for row in excluded_rows})
        self._authorize_read(chat_id, context)
        if root_gap:
            coverage = "PARTIAL"
            missing_report = f"{missing_report}; {root_gap}" if missing_report else root_gap

        replies = [m for m in raw_messages if root_message is None or m is not root_message]
        known_ids = set(by_id)
        if root_message is not None:
            known_ids.add(root_message.message_id)
        missing_parents = sorted({m.parent_id for m in raw_messages
                                  if m.parent_id and m.parent_id not in known_ids})
        if missing_parents:
            coverage = "PARTIAL"
            gap = "PARENT_MISSING:" + ",".join(missing_parents)
            missing_report = f"{missing_report}; {gap}" if missing_report else gap
        parents = {m.message_id: m.parent_id for m in raw_messages if m.parent_id}
        checked_parents = set()
        for ident in parents:
            seen = set()
            cursor = ident
            cycle = False
            while cursor in parents and cursor not in checked_parents:
                if cursor in seen:
                    coverage = "PARTIAL"
                    gap = "PARENT_CYCLE_DETECTED"
                    missing_report = f"{missing_report}; {gap}" if missing_report else gap
                    cycle = True
                    break
                seen.add(cursor)
                cursor = parents[cursor]
            checked_parents.update(seen)
            if cycle:
                break
        authors: Set[str] = set()
        all_resources: List[FeishuResourceRef] = []
        for msg in ([] if root_message is None else [root_message]) + replies:
            authors.add(msg.sender_open_id)
            all_resources.extend(msg.resources)
        replies.sort(key=lambda m: (m.create_time_ms, m.message_id))

        if excluded_rows:
            coverage = "PARTIAL"
            gap = f"NON_MEMBER_ROWS_EXCLUDED:{len(excluded_rows)}"
            missing_report = f"{missing_report}; {gap}" if missing_report else gap

        self._authorize_read(chat_id, context)
        return FeishuThread(
            thread_id=thread_id,
            chat_id=chat_id,
            root_message=root_message,
            replies=tuple(replies),
            authors=tuple(sorted(authors)),
            all_resources=tuple(all_resources),
            coverage=coverage,
            has_more=has_more,
            next_page_token=current_page_token if has_more else None,
            missing_report=missing_report,
            root_state=root_state,
            excluded_rows=tuple(excluded_rows),
            history_pages=tuple(history_pages),
        )

    # -- root evidence -----------------------------------------------------
    def _resolve_root(self, raw_messages, chat_id, thread_id, *, token=None,
                      excluded_message_ids=()):
        """Return ``(root_message, root_state, gap)`` using platform identity only.

        Accepted evidence, in order:
          * an item whose ``message_id`` equals the thread container id - the
            platform states that a topic's container id *is* the root message id;
          * exactly one distinct ``root_id`` declared by the listing, resolved to
            a message that is itself rootless and in the same chat.
        Nothing else. ``root_id is None`` on an arbitrary message is not proof.
        """
        if not raw_messages:
            return None, "NOT_APPLICABLE", ""

        by_id = {m.message_id: m for m in raw_messages}
        container_root = by_id.get(thread_id)
        if (container_root is not None and container_root.root_id in (None, "")
                and not container_root.parent_id and not container_root.deleted):
            if any(m.root_id and m.root_id != container_root.message_id for m in raw_messages):
                return None, "ROOT_AMBIGUOUS", "ROOT_AMBIGUOUS:CONTAINER_CONFLICT"
            return container_root, "VERIFIED", ""

        declared = sorted({m.root_id for m in raw_messages if m.root_id})
        if len(declared) > 1:
            return None, "ROOT_AMBIGUOUS", "ROOT_AMBIGUOUS:" + ",".join(declared)
        if len(declared) == 1:
            candidate_id = declared[0]
            if candidate_id in excluded_message_ids:
                return None, "ROOT_MISSING", f"ROOT_MISSING:{candidate_id}:EXCLUDED_NON_MEMBER"
            candidate = by_id.get(candidate_id)
            if candidate is None:
                try:
                    candidate = self._fetch_message(candidate_id, chat_id, token)
                except CrossChatThreadMismatchError:
                    return None, "ROOT_MISSING", f"ROOT_MISSING:{candidate_id}:CROSS_CHAT"
                except FeishuDiscoveryError as exc:
                    return None, "ROOT_MISSING", f"ROOT_MISSING:{candidate_id}:{exc}"
            if candidate.root_id not in (None, "") or candidate.parent_id or candidate.deleted:
                return None, "ROOT_MISSING", f"ROOT_MISSING:{candidate_id}:NOT_A_ROOT"
            if candidate.thread_id and candidate.thread_id != thread_id:
                return None, "ROOT_MISSING", f"ROOT_MISSING:{candidate_id}:CROSS_THREAD"
            return candidate, "VERIFIED", ""

        # No container identity and no declared root: try the container id itself.
        if thread_id in excluded_message_ids:
            return None, "ROOT_MISSING", f"ROOT_MISSING:{thread_id}:EXCLUDED_NON_MEMBER"
        try:
            candidate = self._fetch_message(thread_id, chat_id, token)
        except CrossChatThreadMismatchError:
            return None, "ROOT_MISSING", f"ROOT_MISSING:{thread_id}:CROSS_CHAT"
        except FeishuDiscoveryError as exc:
            return None, "ROOT_MISSING", f"ROOT_MISSING:{thread_id}:{exc}"
        if candidate.root_id not in (None, "") or candidate.parent_id or candidate.deleted:
            return None, "ROOT_MISSING", f"ROOT_MISSING:{thread_id}:NOT_A_ROOT"
        if candidate.thread_id and candidate.thread_id != thread_id:
            return None, "ROOT_MISSING", f"ROOT_MISSING:{thread_id}:CROSS_THREAD"
        return candidate, "VERIFIED", ""

    # -- single message ----------------------------------------------------
    def get_message(self, message_id: str, *, token: Optional[str] = None,
                    context=None) -> FeishuRawMessage:
        """Read one message. The chat is resolved *before* any SDK call."""
        chat_id = self._resolve_message_chat(message_id, context)
        self._authorize_read(chat_id, context)
        result = self._fetch_message(message_id, chat_id, token)
        self._authorize_read(chat_id, context)
        return result

    def _resolve_message_chat(self, message_id: str, context) -> str:
        if self.gate is not None and context is not None:
            envelope = getattr(context, "envelope", None)
            message = getattr(envelope, "message", None)
            if getattr(message, "message_id", None) == message_id:
                return context.conversation_ref
        if self.scope_resolver is not None:
            return self.scope_resolver.resolve(message_id)
        raise ScopeUnresolvedError(
            f"MESSAGE_SCOPE_UNRESOLVED_BEFORE_READ: {message_id}")

    def _fetch_message(self, message_id: str, chat_id: str,
                       token: Optional[str] = None) -> FeishuRawMessage:
        """Authorised transport read. Callers must already hold a read grant."""
        resp = self.driver.get_message(message_id, token=token)
        if resp.status_code != 200 or not resp.item:
            raise FeishuDiscoveryError(
                f"GET_MESSAGE_FAILED: id={message_id}, status={resp.status_code}")
        msg = self._build_raw_message(resp.item)
        if msg.message_id != message_id:
            raise FeishuDiscoveryError("ORIGINAL_MESSAGE_ID_MISMATCH")
        if msg.chat_id != chat_id:
            raise CrossChatThreadMismatchError(
                f"Message {message_id} belongs to {msg.chat_id}, expected {chat_id}")
        return msg

    # -- event parsing -----------------------------------------------------
    def parse_event(self, event_payload: Dict[str, Any], *, context=None) -> FeishuRawMessage:
        """Parse an already-received ``im.message.receive_v1`` payload.

        This performs no SDK read; authentication of the inbound event belongs
        to the transport. The check below only enforces that a declared origin
        is internally consistent.
        """
        event = event_payload.get("event", {})
        msg_obj = event.get("message", {})
        sender_obj = event.get("sender", {})

        chat_id = msg_obj.get("chat_id", "")
        self._verify_transport_origin(chat_id)

        sender_id_obj = sender_obj.get("sender_id", {})
        sender_open_id = sender_id_obj.get("open_id") or sender_id_obj.get("user_id", "unknown_user")
        sender_type = sender_obj.get("sender_type", "user")

        message_id = msg_obj.get("message_id", "")
        msg_type = msg_obj.get("message_type", "text")
        raw_content = msg_obj.get("content", "{}")

        content_text, resources = parse_message_content(message_id, msg_type, raw_content)

        create_time_ms = int(msg_obj.get("create_time", 0))
        update_time_raw = msg_obj.get("update_time")
        update_time_ms = int(update_time_raw) if update_time_raw and str(update_time_raw).isdigit() else None
        updated = bool(msg_obj.get("updated", False))

        # Platform revision evidence only. ``updated``/``update_time`` are kept as
        # raw hints for the L1 Source Owner but are never decoded into a count.
        if "source_revision" in msg_obj:
            source_revision = int(msg_obj["source_revision"])
        elif "revision" in msg_obj:
            source_revision = int(msg_obj["revision"])
        else:
            source_revision = None

        source_version_raw = msg_obj.get("source_version")
        source_version = int(source_version_raw) if source_version_raw and str(source_version_raw).isdigit() else None

        return FeishuRawMessage(
            message_id=message_id,
            chat_id=chat_id,
            chat_type=msg_obj.get("chat_type", "group"),
            sender_open_id=sender_open_id,
            sender_type=sender_type,
            msg_type=msg_type,
            content_text=content_text,
            raw_content_json=raw_content,
            create_time_ms=create_time_ms,
            update_time_ms=update_time_ms,
            deleted=bool(msg_obj.get("deleted", False)),
            updated=updated,
            root_id=msg_obj.get("root_id") or None,
            parent_id=msg_obj.get("parent_id") or None,
            thread_id=msg_obj.get("thread_id") or None,
            source_revision=source_revision,
            source_version=source_version,
            resources=resources,
        )

    # -- normalisation -----------------------------------------------------
    def _build_raw_message(self, raw_item: Dict[str, Any], fallback_chat_id: str = "") -> FeishuRawMessage:
        message_id = raw_item.get("message_id", "")
        msg_type = raw_item.get("msg_type") or raw_item.get("message_type") or "text"

        body = raw_item.get("body")
        if isinstance(body, dict) and "content" in body:
            raw_content = body["content"]
        else:
            raw_content = raw_item.get("content", "{}")
        if raw_content is None:
            raw_content = "{}"

        content_text, resources = parse_message_content(message_id, msg_type, raw_content)

        sender = raw_item.get("sender", {})
        if isinstance(sender, dict):
            sender_id = sender.get("id") or sender.get("sender_id", {}).get("open_id", "unknown_sender")
            sender_type = sender.get("sender_type", "user")
        else:
            sender_id = "unknown_sender"
            sender_type = "user"

        chat_id = raw_item.get("chat_id") or fallback_chat_id
        create_time_raw = raw_item.get("create_time", 0)
        create_time_ms = int(create_time_raw) if str(create_time_raw).isdigit() else 0

        update_time_raw = raw_item.get("update_time")
        update_time_ms = int(update_time_raw) if update_time_raw and str(update_time_raw).isdigit() else None
        updated = bool(raw_item.get("updated", False))

        source_rev_raw = raw_item.get("source_revision") or raw_item.get("revision")
        if source_rev_raw is not None and str(source_rev_raw).isdigit():
            source_revision = int(source_rev_raw)
        else:
            source_revision = None

        source_version_raw = raw_item.get("source_version")
        source_version = int(source_version_raw) if source_version_raw and str(source_version_raw).isdigit() else None

        return FeishuRawMessage(
            message_id=message_id,
            chat_id=chat_id,
            chat_type=raw_item.get("chat_type", "group"),
            sender_open_id=sender_id,
            sender_type=sender_type,
            msg_type=msg_type,
            content_text=content_text,
            raw_content_json=raw_content,
            create_time_ms=create_time_ms,
            update_time_ms=update_time_ms,
            deleted=bool(raw_item.get("deleted", False)),
            updated=updated,
            root_id=raw_item.get("root_id") or None,
            parent_id=raw_item.get("parent_id") or None,
            thread_id=raw_item.get("thread_id") or None,
            source_revision=source_revision,
            source_version=source_version,
            resources=resources,
        )
