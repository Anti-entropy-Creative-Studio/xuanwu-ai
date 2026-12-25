"""Minimal single-owner identity and vault adapter for Xuanwu AI Personal Solo (Apache-2.0).

Strictly zero elif chains, <= 4 branches per function, zero Emoji.
Does NOT require any multi-member `organization.sqlite` database.
Binds the single local owner deterministically to `PersonVault/owner/` and accepts
only owner-bound Feishu direct messages (`p2p`) and interactive card callbacks
(`card.action.trigger`).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths

OWNER_VAULT_ID = "owner"
ALLOWED_CHAT_TYPES: frozenset[str] = frozenset({"p2p"})
ALLOWED_CALLBACK_EVENTS: frozenset[str] = frozenset({
    "im.message.receive_v1",
    "im.message.recalled_v1",
    "card.action.trigger",
})


@dataclass(frozen=True)
class PersonalOwnerVault:
    data_root: Path
    vault_id: str = OWNER_VAULT_ID

    @property
    def vault_dir(self) -> Path:
        return self.data_root / "PersonVault" / self.vault_id

    @property
    def memory_md(self) -> Path:
        return self.vault_dir / "MEMORY.md"

    @property
    def ltm_dir(self) -> Path:
        return self.vault_dir / "long_term_memory"

    @property
    def highlights_jsonl(self) -> Path:
        return self.vault_dir / "recent_highlights.jsonl"

    @property
    def skills_dir(self) -> Path:
        return self.vault_dir / "l4_skills"

    def ensure_layout(self) -> dict[str, Path]:
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.ltm_dir.mkdir(parents=True, exist_ok=True)
        self.skills_dir.mkdir(parents=True, exist_ok=True)
        if not self.memory_md.is_file():
            self.memory_md.write_text(
                "# 个人记忆账本 (MEMORY.md｜owner)\n\n"
                "## 核心锁定偏好 (USER_EDIT)\n"
                "# 暂无手动锁定偏好\n\n"
                "## 动态习得记忆 (AGENT_CURATED)\n"
                "# 暂无动态习得记忆\n",
                encoding="utf-8",
            )
        return {
            "vault_dir": self.vault_dir,
            "memory_md": self.memory_md,
            "ltm_dir": self.ltm_dir,
            "highlights_jsonl": self.highlights_jsonl,
            "skills_dir": self.skills_dir,
        }


class PersonalSoloAuthAdapter:
    """Single-owner authorization guard for Personal Solo Feishu P2P and cards."""

    def __init__(
        self,
        *,
        data_root: Path | str | None = None,
        owner_open_id: str = "",
    ) -> None:
        root = Path(data_root) if data_root is not None else XuanwuPlatformPaths(edition="personal_solo").data_root()
        self.vault = PersonalOwnerVault(data_root=root)
        self.owner_open_id = owner_open_id.strip()

    def bind_owner_open_id(self, open_id: str) -> str:
        clean = str(open_id or "").strip()
        if not clean:
            raise ValueError("OWNER_OPEN_ID_EMPTY")
        if self.owner_open_id and self.owner_open_id != clean:
            raise PermissionError("PERSONAL_SOLO_OWNER_ALREADY_BOUND")
        self.owner_open_id = clean
        return self.owner_open_id

    def _authorize_recall_or_sender(
        self,
        event_type: str,
        sender_open_id: str,
        chat_id: str,
        bound_chat_id: str,
    ) -> str:
        if event_type == "im.message.recalled_v1":
            cid = str(chat_id or "").strip()
            bound = str(bound_chat_id or "").strip()
            if not cid or (bound and cid != bound):
                return "RECALL_CHAT_NOT_OWNER_SESSION"
            return ""
        sender = str(sender_open_id or "").strip()
        if self.owner_open_id and sender != self.owner_open_id:
            return "SENDER_NOT_OWNER"
        return ""

    def authorize_event(
        self,
        *,
        event_type: str,
        chat_type: str = "p2p",
        sender_open_id: str = "",
        chat_id: str = "",
        bound_chat_id: str = "",
    ) -> dict[str, Any]:
        if event_type not in ALLOWED_CALLBACK_EVENTS:
            return {"allowed": False, "reason": "EVENT_TYPE_NOT_ALLOWED", "vault_id": OWNER_VAULT_ID}
        if event_type == "im.message.receive_v1" and chat_type not in ALLOWED_CHAT_TYPES:
            return {"allowed": False, "reason": "PERSONAL_SOLO_P2P_ONLY", "vault_id": OWNER_VAULT_ID}
        deny_reason = self._authorize_recall_or_sender(event_type, sender_open_id, chat_id, bound_chat_id)
        if deny_reason:
            return {"allowed": False, "reason": deny_reason, "vault_id": OWNER_VAULT_ID}
        return {
            "allowed": True,
            "reason": "OWNER_AUTHORIZED",
            "role": "OWNER",
            "vault_id": OWNER_VAULT_ID,
            "vault_dir": str(self.vault.vault_dir),
        }
