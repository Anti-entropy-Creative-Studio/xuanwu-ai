"""S-03 Feishu self-provisioned channel approval closure, ChannelProvisioningSagaFSM 7-stage
L1 hot-mount (untouched self.custody + Copy-on-Write route swap), and dual-cabin ratchet.

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero Emoji.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import importlib
import os
def _load_posix_fcntl() -> Any:
    if os.name != "posix":
        return None
    try:
        return importlib.import_module("fcntl")
    except ImportError:
        return None


fcntl = _load_posix_fcntl()
from pathlib import Path
import tempfile
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Literal, Mapping

CabinKind = Literal["CABIN_STUDIO_INTEL", "CABIN_HEALTH_DIET"]
SagaStage = Literal[
    "STAGE_1_VERIFY_APPROVAL",
    "STAGE_2_CREATE_REMOTE_CHAT",
    "STAGE_3_LOCK_PERMISSIONS",
    "STAGE_4_DYNAMIC_SCHEMA_PLAN",
    "STAGE_5_PROVISION_SHARD",
    "STAGE_6_COW_ROUTE_SWAP",
    "STAGE_7_EMIT_WELCOME_RECEIPT",
]

SEVEN_PROVISIONING_STAGES: tuple[SagaStage, ...] = (
    "STAGE_1_VERIFY_APPROVAL",
    "STAGE_2_CREATE_REMOTE_CHAT",
    "STAGE_3_LOCK_PERMISSIONS",
    "STAGE_4_DYNAMIC_SCHEMA_PLAN",
    "STAGE_5_PROVISION_SHARD",
    "STAGE_6_COW_ROUTE_SWAP",
    "STAGE_7_EMIT_WELCOME_RECEIPT",
)


@dataclass(frozen=True, slots=True)
class CabinPolicySpec:
    cabin_kind: CabinKind
    edition: Literal["ENTERPRISE", "PERSONAL"]
    account_role: str
    allow_group_threads: bool
    add_member_permission: str
    share_card_permission: str
    single_owner_ratchet: bool
    supports_meal_vision_and_recipe_img: bool


DUAL_CABIN_POLICY_TABLE: Mapping[CabinKind, CabinPolicySpec] = MappingProxyType({
    "CABIN_HEALTH_DIET": CabinPolicySpec(
        cabin_kind="CABIN_HEALTH_DIET",
        edition="PERSONAL",
        account_role="LEADER_PERSONAL_ACCOUNT",
        allow_group_threads=False,
        add_member_permission="only_owner",
        share_card_permission="not_allowed",
        single_owner_ratchet=True,
        supports_meal_vision_and_recipe_img=True,
    ),
})


@dataclass(frozen=True, slots=True)
class CabinRatchetState:
    chat_id: str
    cabin_kind: CabinKind
    cabin_epoch: int
    downgrade_latched: bool
    private_memory_allowed: bool
    global_policy_epoch_touched: bool


def create_initial_cabin_state(chat_id: str, cabin_kind: CabinKind) -> CabinRatchetState:
    policy = DUAL_CABIN_POLICY_TABLE[cabin_kind]
    return CabinRatchetState(
        chat_id=str(chat_id),
        cabin_kind=cabin_kind,
        cabin_epoch=1,
        downgrade_latched=False,
        private_memory_allowed=policy.single_owner_ratchet,
        global_policy_epoch_touched=False,
    )


def observe_cabin_membership_zero_io(state: CabinRatchetState, member_count: int) -> CabinRatchetState:
    """Zero-I/O irreversible ratchet: 2nd member joining CABIN_HEALTH_DIET increments cabin_epoch and severs private memory."""
    policy = DUAL_CABIN_POLICY_TABLE[state.cabin_kind]
    if not policy.single_owner_ratchet:
        return state
    if state.downgrade_latched:
        return state
    if int(member_count) >= 2:
        return CabinRatchetState(
            chat_id=state.chat_id,
            cabin_kind=state.cabin_kind,
            cabin_epoch=state.cabin_epoch + 1,
            downgrade_latched=True,
            private_memory_allowed=False,
            global_policy_epoch_touched=False,
        )
    return state


@dataclass(frozen=True, slots=True)
class ProvisionAckReceipt:
    proposal_id: str
    cabin_kind: CabinKind
    ack_latency_ms: float
    within_50ms_sla: bool
    card_patch: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ProvisionSagaOutcome:
    proposal_id: str
    cabin_kind: CabinKind
    chat_id: str
    completed_stages: tuple[SagaStage, ...]
    custody_mutated: bool
    route_entry: Mapping[str, Any]
    cabin_state: CabinRatchetState
    welcome_receipt: Mapping[str, Any]


class ChannelProvisioningSagaFSM:
    """Hot-mounts approved Feishu cabins in 7 post-ack stages via CoW route swap without mutating baseline custody."""

    def __init__(
        self,
        *,
        baseline_custody: tuple[str, ...],
        initial_routes: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> None:
        self.custody: tuple[str, ...] = tuple(baseline_custody)
        self._routes: Mapping[str, Mapping[str, Any]] = MappingProxyType(dict(initial_routes or {}))
        self._by_chat: Mapping[str, Mapping[str, Any]] = MappingProxyType(
            {str(v.get("chat_id") or k): v for k, v in (initial_routes or {}).items()}
        )
        self._dynamic_schema_plans: dict[str, Mapping[str, Any]] = {}
        self._provisioned_shards: dict[str, Mapping[str, Any]] = {}

    @property
    def routes(self) -> Mapping[str, Mapping[str, Any]]:
        return self._routes

    @property
    def by_chat(self) -> Mapping[str, Mapping[str, Any]]:
        return self._by_chat

    def ack_p2p_confirm_click(
        self,
        proposal_id: str,
        cabin_kind: CabinKind,
        *,
        nonce: str = "",
        actor_id: str = "",
        nonce_ledger: Any = None,
    ) -> ProvisionAckReceipt:
        t0 = time.perf_counter()
        policy = DUAL_CABIN_POLICY_TABLE[cabin_kind]
        replayed = False
        if nonce and nonce_ledger is not None:
            replayed = not bool(nonce_ledger.claim_once(nonce, actor_id=actor_id))
        header_txt = "已收到确认，请勿重复创建" if replayed else "已确认，正在创建专舱"
        patch = {
            "schema": "2.0",
            "header": {"template": "grey", "title": {"tag": "plain_text", "content": header_txt}},
            "body": {"elements": [{"tag": "markdown", "content": f"正在异步挂载 `{policy.cabin_kind}` 路由，请稍候。"}]},
            "idempotent_replay": replayed,
        }
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return ProvisionAckReceipt(proposal_id, cabin_kind, elapsed_ms, elapsed_ms < 50.0, patch)

    def run_post_ack_seven_stage_saga(
        self,
        *,
        proposal_id: str,
        cabin_kind: CabinKind,
        approved_by: str,
        create_chat_fn: Callable[[CabinPolicySpec], str],
        lock_permissions_fn: Callable[[str, CabinPolicySpec], bool],
        provision_shard_fn: Callable[[str, CabinPolicySpec], Mapping[str, Any]],
        emit_welcome_fn: Callable[[str, CabinPolicySpec], Mapping[str, Any]],
    ) -> ProvisionSagaOutcome:
        custody_before = self.custody
        policy = DUAL_CABIN_POLICY_TABLE[cabin_kind]
        if not str(approved_by or "").strip():
            raise PermissionError("APPROVAL_ACTOR_REQUIRED")
        chat_id = str(create_chat_fn(policy)).strip()
        if not chat_id or not bool(lock_permissions_fn(chat_id, policy)):
            raise RuntimeError("REMOTE_CHAT_PROVISION_OR_LOCK_FAILED")
        schema_plan = MappingProxyType({
            "chat_id": chat_id,
            "cabin_kind": cabin_kind,
            "edition": policy.edition,
            "allow_group_threads": policy.allow_group_threads,
            "dynamic_mount": True,
        })
        self._dynamic_schema_plans[chat_id] = schema_plan
        shard_receipt = dict(provision_shard_fn(chat_id, policy))
        self._provisioned_shards[chat_id] = MappingProxyType(shard_receipt)
        route_entry = self._cow_swap_route(chat_id, cabin_kind, policy, shard_receipt)
        welcome = dict(emit_welcome_fn(chat_id, policy))
        cabin_state = create_initial_cabin_state(chat_id, cabin_kind)
        return ProvisionSagaOutcome(
            proposal_id=proposal_id,
            cabin_kind=cabin_kind,
            chat_id=chat_id,
            completed_stages=SEVEN_PROVISIONING_STAGES,
            custody_mutated=self.custody != custody_before,
            route_entry=route_entry,
            cabin_state=cabin_state,
            welcome_receipt=MappingProxyType(welcome),
        )

    def _cow_swap_route(
        self,
        chat_id: str,
        cabin_kind: CabinKind,
        policy: CabinPolicySpec,
        shard_receipt: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        entry = MappingProxyType({
            "chat_id": chat_id,
            "cabin_kind": cabin_kind,
            "edition": policy.edition,
            "allow_group_threads": policy.allow_group_threads,
            "shard_id": str(shard_receipt.get("shard_id") or f"shard-{chat_id}"),
        })
        new_routes = dict(self._routes)
        new_routes[cabin_kind] = entry
        new_by_chat = dict(self._by_chat)
        new_by_chat[chat_id] = entry
        self._routes = MappingProxyType(new_routes)
        self._by_chat = MappingProxyType(new_by_chat)
        return entry


def _flock_op(fd: int, unlock: bool = False) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN if unlock else fcntl.LOCK_EX)


class CabinRatchetStore:
    """Persistent 0o600 RLock + fcntl.flock irreversible dual-cabin epoch ratchet store."""

    def __init__(self, state_path: str | Path) -> None:
        self._path = Path(state_path)
        self._lock_path = self._path.with_suffix(self._path.suffix + ".lock")
        self._rlock = threading.RLock()

    def _read_all_locked(self) -> dict[str, dict[str, Any]]:
        if not self._path.is_file():
            return {}
        return json.loads(self._path.read_text(encoding="utf-8"))

    def _write_all_locked(self, doc: Mapping[str, Mapping[str, Any]]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        raw = (json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(dir=str(self._path.parent), prefix=".cabin_ratchet_tmp_")
        try:
            getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
            os.write(fd, raw)
            os.fsync(fd)
            os.close(fd)
            os.replace(tmp_name, self._path)
        except BaseException:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def observe_membership(self, chat_id: str, cabin_kind: CabinKind, member_count: int) -> CabinRatchetState:
        with self._rlock:
            self._lock_path.parent.mkdir(parents=True, exist_ok=True)
            lfd = os.open(str(self._lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                getattr(os, "fchmod", lambda *_a: None)(lfd, 0o600)
                _flock_op(lfd)
                return self._observe_under_flock(str(chat_id), cabin_kind, int(member_count))
            finally:
                _flock_op(lfd, unlock=True)
                os.close(lfd)

    def _observe_under_flock(self, chat_id: str, cabin_kind: CabinKind, member_count: int) -> CabinRatchetState:
        doc = self._read_all_locked()
        existing = doc.get(chat_id)
        current = (
            CabinRatchetState(
                chat_id=chat_id,
                cabin_kind=existing["cabin_kind"],
                cabin_epoch=int(existing["cabin_epoch"]),
                downgrade_latched=bool(existing["downgrade_latched"]),
                private_memory_allowed=bool(existing["private_memory_allowed"]),
                global_policy_epoch_touched=bool(existing.get("global_policy_epoch_touched", False)),
            )
            if existing
            else create_initial_cabin_state(chat_id, cabin_kind)
        )
        nxt = observe_cabin_membership_zero_io(current, member_count)
        doc[chat_id] = {
            "chat_id": nxt.chat_id,
            "cabin_kind": nxt.cabin_kind,
            "cabin_epoch": nxt.cabin_epoch,
            "downgrade_latched": nxt.downgrade_latched,
            "private_memory_allowed": nxt.private_memory_allowed,
            "global_policy_epoch_touched": nxt.global_policy_epoch_touched,
        }
        self._write_all_locked(doc)
        return nxt

    def get_chat_vault_fence(self, chat_id: str) -> tuple[bool, int]:
        """Return `(private_memory_allowed, cabin_epoch)` for M03 bitmap and EpochFencedRecallCache."""
        with self._rlock:
            row = self._read_all_locked().get(str(chat_id))
            if row is None:
                return True, 1
            return bool(row.get("private_memory_allowed", True)), int(row.get("cabin_epoch", 1))
