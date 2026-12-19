"""C06: L4 SKILL.md 3-tier progressive loader, HostPort (`_tessera_view` HMAC), and BrainstormContinuityAnchor.

Physical domain isolation:
- Personal private: `<workspace_root>/PersonVault/<internal_member_id>/l4_skills/<slug>/SKILL.md`
- Studio shared: `<workspace_root>/PersonVault/<studio_id>/l4_skills/<slug>/SKILL.md` (BOSS write only)
- System builtin: `xcsoa_runtime/l4/builtin_specs/<slug>/SKILL.md` (read-only)

Satisfies B3 (`inspect.ismethod` + `TesseraSource.validate_result` `_tessera_view` HMAC + `_dependencies`),
Gate 4 (zero forbidden protocol terms), WEB_TAINTED write lock, and fold-exempt brainstorm continuity.
All functions maintain AST `If` <= 10.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable

from xcsoa_runtime.auth import AccessDenied
from xcsoa_runtime.workspace.runtime_registry import register_result_type


L4_RESULT_TYPE = "L4SkillTrajectoryObservation"
register_result_type(L4_RESULT_TYPE)

BUILTIN_SPECS_DIR = Path(__file__).resolve().parent / "builtin_specs"
L0_LINE_MAX_TOKENS = 45
L1_PROTOCOL_MAX_TOKENS = 900
BRAINSTORM_SLOT_MAX_TOKENS = 320
BRAINSTORM_WM_NAME = "brainstorm_skill_spec"
BOSS_ROLES = frozenset({"OWNER", "CREATIVE_SYSTEMS_DIRECTOR", "OWNER"})

_GATE4_FORBIDDEN = ("call_desk.propose", "call_desk.stop", "target_role", "has_next_call")
_FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.DOTALL)
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")


def _estimate_tokens(text: str) -> int:
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other = max(0, len(text) - cjk)
    return int(cjk * 1.15 + other / 3.8) + 1


def _parse_frontmatter(raw: str) -> tuple[dict[str, str], str]:
    m = _FRONTMATTER_RE.match(raw)
    if not m:
        return {}, raw.strip()
    meta: dict[str, str] = {}
    for line in m.group(1).splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip()
    return meta, raw[m.end() :].strip()


def validate_skill_markdown_gate4(raw_md: str) -> list[str]:
    """Validate YAML frontmatter, zero Gate 4 forbidden terms, and L1 token budget."""
    errors: list[str] = []
    if not str(raw_md or "").lstrip().startswith("---"):
        errors.append("FRONTMATTER_MISSING")
    for pat in _GATE4_FORBIDDEN:
        if pat in raw_md:
            errors.append(f"GATE4_FORBIDDEN_PROTOCOL_TERM:{pat}")
    _, body = _parse_frontmatter(raw_md)
    if not body:
        errors.append("EMPTY_SKILL_BODY")
    if _estimate_tokens(body) > L1_PROTOCOL_MAX_TOKENS:
        errors.append(f"L1_TOKEN_LIMIT_EXCEEDED:{_estimate_tokens(body)}>{L1_PROTOCOL_MAX_TOKENS}")
    return errors


def _cosine_sim(vec_a: list[float], vec_b: list[float]) -> float:
    if not vec_a or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    na = math.sqrt(sum(a * a for a in vec_a))
    nb = math.sqrt(sum(b * b for b in vec_b))
    return (dot / (na * nb)) if (na > 0.0 and nb > 0.0) else 0.0


def _fallback_embed(text: str, dim: int = 64) -> list[float]:
    vec = [0.0] * dim
    clean = str(text or "").lower()
    for i in range(max(1, len(clean) - 1)):
        gram = clean[i : i + 2]
        h = int(hashlib.blake2b(gram.encode("utf-8"), digest_size=4).hexdigest(), 16)
        vec[h % dim] += 1.0
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def _extract_l1_and_sections(body: str) -> tuple[str, list[str]]:
    headings = [ln.strip("# ").strip() for ln in body.splitlines() if ln.startswith("## ")]
    l1_body = body
    while _estimate_tokens(l1_body) > L1_PROTOCOL_MAX_TOKENS and len(l1_body) > 120:
        l1_body = l1_body[: int(len(l1_body) * 0.85)].rstrip() + "\n…（更多细节请展开 L2）"
    return l1_body, headings


def _extract_l2_section(skill_dir: Path, body: str, section: str) -> str:
    clean_sec = str(section or "").strip()
    if clean_sec.startswith("references/"):
        ref_path = (skill_dir / clean_sec).resolve()
        if str(ref_path).startswith(str(skill_dir.resolve())) and ref_path.is_file():
            return ref_path.read_text(encoding="utf-8")
        raise FileNotFoundError(f"L4_SKILL_REFERENCE_NOT_FOUND:{clean_sec}")
    blocks = re.split(r"(?m)^(?=##\s+)", body)
    for blk in blocks:
        first_line = blk.splitlines()[0] if blk.splitlines() else ""
        if clean_sec.lower() in first_line.lower():
            return blk.strip()
    raise KeyError(f"L4_SKILL_SECTION_NOT_FOUND:{clean_sec}")


class L4SkillVault:
    """Manages physically isolated Personal, Studio Shared, and Builtin L4 `SKILL.md` stores."""

    def __init__(
        self,
        workspace_root: str | Path,
        *,
        studio_id: str = "antientropy-studio",
        embed_fn: Callable[[str], list[float]] | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root)
        self.studio_id = studio_id
        self._embed_fn = embed_fn or _fallback_embed
        self._lock = threading.RLock()

    def personal_skills_dir(self, internal_member_id: str) -> Path:
        return self.workspace_root / "PersonVault" / str(internal_member_id) / "l4_skills"

    def studio_skills_dir(self, studio_id: str | None = None) -> Path:
        return self.workspace_root / "PersonVault" / str(studio_id or self.studio_id) / "l4_skills"

    def _scan_domain(self, root: Path, domain: str) -> list[dict[str, Any]]:
        if not root.is_dir():
            return []
        found: list[dict[str, Any]] = []
        for sdir in sorted(root.iterdir()):
            md_path = sdir / "SKILL.md"
            if sdir.is_dir() and md_path.is_file():
                raw = md_path.read_text(encoding="utf-8")
                meta, body = _parse_frontmatter(raw)
                slug = str(meta.get("skill_slug") or sdir.name)
                summary = str(meta.get("trigger_summary") or body.splitlines()[0] if body else slug)[:90]
                found.append({
                    "slug": slug,
                    "domain": domain,
                    "skill_dir": sdir,
                    "path": md_path,
                    "trigger_summary": summary,
                    "raw_md": raw,
                    "body": body,
                    "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                })
        return found

    def list_accessible_skills(self, internal_member_id: str, *, studio_id: str | None = None) -> list[dict[str, Any]]:
        return (
            self._scan_domain(self.personal_skills_dir(internal_member_id), "PERSONAL")
            + self._scan_domain(self.studio_skills_dir(studio_id), "STUDIO_SHARED")
            + self._scan_domain(BUILTIN_SPECS_DIR, "BUILTIN_READONLY")
        )

    def render_l0_tail_catalog(
        self,
        *,
        internal_member_id: str,
        query_text: str,
        top_k: int = 5,
        registry: Any = None,
    ) -> tuple[str, list[dict[str, Any]]]:
        """Rank accessible skills by vector similarity and emit L0 lines (`<= 45 tokens` each) for tail_delta."""
        skills = self.list_accessible_skills(internal_member_id)
        if not skills:
            return "", []
        q_vec = self._embed_fn(query_text or "skill")
        scored = sorted(
            skills,
            key=lambda s: _cosine_sim(q_vec, self._embed_fn(f"{s['slug']} {s['trigger_summary']}")),
            reverse=True,
        )[: max(1, int(top_k))]
        lines = ["[L4 技能目录（L0 按需展开，调 skill.load(skill_ref='SKL*', level='L1'|'L2')）]"]
        catalog: list[dict[str, Any]] = []
        for idx, sk in enumerate(scored, 1):
            handle = f"SKL{idx}"
            line = self._fit_l0_line(handle, sk["slug"], sk["trigger_summary"])
            lines.append(line)
            item = {"handle": handle, "slug": sk["slug"], "domain": sk["domain"], "path": str(sk["path"]), "sha256": sk["sha256"]}
            catalog.append(item)
            if registry is not None and hasattr(registry, "register_skill"):
                registry.register_skill(handle, slug=sk["slug"], domain=sk["domain"], path=str(sk["path"]), sha256=sk["sha256"])
        return "\n".join(lines), catalog

    def _fit_l0_line(self, handle: str, slug: str, summary: str) -> str:
        desc = str(summary or "").replace("\n", " ").strip()
        line = f"{handle} | {slug} | {desc}"
        while _estimate_tokens(line) > L0_LINE_MAX_TOKENS and len(desc) > 8:
            desc = desc[:-6].rstrip() + "…"
            line = f"{handle} | {slug} | {desc}"
        return line

    def load_skill(
        self,
        *,
        internal_member_id: str,
        slug_or_handle: str,
        level: str = "L1",
        section: str = "",
        handle_map: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        target_slug = (handle_map or {}).get(slug_or_handle, slug_or_handle)
        match = next((s for s in self.list_accessible_skills(internal_member_id) if s["slug"] == target_slug), None)
        if match is None:
            raise KeyError(f"L4_SKILL_NOT_FOUND:{slug_or_handle}")
        lvl = str(level or "L1").upper()
        if lvl == "L0":
            return {"status": "FOUND", "slug": match["slug"], "domain": match["domain"], "level": "L0", "content": self._fit_l0_line("SKL", match["slug"], match["trigger_summary"]), "sha256": match["sha256"]}
        if lvl == "L1":
            l1_body, headings = _extract_l1_and_sections(match["body"])
            refs = sorted(f"references/{p.name}" for p in (match["skill_dir"] / "references").glob("*.md")) if (match["skill_dir"] / "references").is_dir() else []
            return {"status": "FOUND", "slug": match["slug"], "domain": match["domain"], "level": "L1", "content": l1_body, "l2_sections": headings + refs, "token_estimate": _estimate_tokens(l1_body), "sha256": match["sha256"]}
        if lvl == "L2":
            slice_txt = _extract_l2_section(match["skill_dir"], match["body"], section)
            return {"status": "FOUND", "slug": match["slug"], "domain": match["domain"], "level": "L2", "section": section, "content": slice_txt, "sha256": match["sha256"]}
        raise ValueError(f"INVALID_SKILL_LEVEL:{level}")

    def create_skill(
        self,
        *,
        caller_internal_member_id: str,
        caller_role: str,
        skill_slug: str,
        trigger_summary: str,
        protocol_markdown: str,
        target_domain: str = "PERSONAL",
        target_member_id: str | None = None,
        references: dict[str, str] | None = None,
        from_observation_refs: list[str] | tuple[str, ...] = (),
        tainted: bool = False,
        explicit_human_override: bool = False,
    ) -> dict[str, Any]:
        if tainted and not explicit_human_override:
            raise PermissionError("WEB_TAINTED_SKILL_CREATE_FORBIDDEN")
        slug = str(skill_slug or "").strip().lower()
        if not _SLUG_RE.match(slug):
            raise ValueError(f"INVALID_SKILL_SLUG:{skill_slug}")
        dest_dir = self._resolve_authorized_write_dir(caller_internal_member_id, caller_role, target_domain, target_member_id, slug)
        full_md = self._build_skill_document(slug, target_domain, trigger_summary, protocol_markdown, from_observation_refs)
        errors = validate_skill_markdown_gate4(full_md)
        if errors:
            raise ValueError("SKILL_GATE4_VALIDATION_FAILED:" + ",".join(errors))
        with self._lock:
            dest_dir.mkdir(parents=True, exist_ok=True)
            skill_file = dest_dir / "SKILL.md"
            tmp = skill_file.with_name(".SKILL.md.tmp")
            tmp.write_text(full_md, encoding="utf-8")
            tmp.replace(skill_file)
            for ref_name, ref_body in (references or {}).items():
                ref_dir = dest_dir / "references"
                ref_dir.mkdir(parents=True, exist_ok=True)
                (ref_dir / Path(ref_name).name).write_text(str(ref_body), encoding="utf-8")
        return {
            "status": "FOUND",
            "action": "CREATED",
            "skill_slug": slug,
            "domain": target_domain.upper(),
            "path": str(skill_file),
            "sha256": hashlib.sha256(full_md.encode("utf-8")).hexdigest(),
            "from_observation_refs": list(from_observation_refs),
        }

    def _resolve_authorized_write_dir(
        self,
        caller_id: str,
        caller_role: str,
        target_domain: str,
        target_member_id: str | None,
        slug: str,
    ) -> Path:
        dom = str(target_domain or "PERSONAL").upper()
        if dom == "BUILTIN_READONLY":
            raise AccessDenied("L4_SKILL_BUILTIN_READONLY")
        if dom == "STUDIO_SHARED":
            if str(caller_role or "").upper() not in BOSS_ROLES:
                raise AccessDenied("L4_SKILL_SHARED_WRITE_REQUIRES_BOSS")
            return self.studio_skills_dir() / slug
        if target_member_id and str(target_member_id) != str(caller_id):
            raise AccessDenied("L4_SKILL_CROSS_MEMBER_WRITE_DENIED")
        return self.personal_skills_dir(caller_id) / slug

    def _build_skill_document(
        self,
        slug: str,
        domain: str,
        trigger_summary: str,
        protocol_markdown: str,
        from_obs_refs: list[str] | tuple[str, ...],
    ) -> str:
        clean_body = str(protocol_markdown or "").strip()
        if clean_body.startswith("---"):
            return clean_body + "\n"
        obs_str = ", ".join(str(x) for x in from_obs_refs) if from_obs_refs else "NONE"
        return (
            f"---\n"
            f"skill_slug: {slug}\n"
            f"domain: {str(domain).upper()}\n"
            f"trigger_summary: {str(trigger_summary or slug).strip()[:120]}\n"
            f"from_observation_refs: [{obs_str}]\n"
            f"---\n"
            f"{clean_body}\n"
        )


class L4SkillHostPort:
    """Host-bound instance port satisfying `inspect.ismethod` and `TesseraSource.validate_result` (`_tessera_view`)."""

    def __init__(
        self,
        vault: L4SkillVault,
        *,
        tessera_source: Any = None,
        resolve_member_fn: Callable[[Any], tuple[str, str]] | None = None,
        taint_checker_fn: Callable[[Any, dict[str, Any] | None], bool] | None = None,
        verified_dep_provider: Callable[[Any, dict[str, Any] | None], list[dict[str, Any]]] | None = None,
    ) -> None:
        self.vault = vault
        self.tessera_source = tessera_source
        self._resolve_member = resolve_member_fn or self._default_resolve_member
        self._is_tainted = taint_checker_fn or self._default_taint_check
        self._dep_provider = verified_dep_provider

    def _default_resolve_member(self, ctx: Any) -> tuple[str, str]:
        mid = str(getattr(ctx, "internal_member_id", None) or getattr(ctx, "member_id", None) or getattr(ctx, "principal_id", None) or "unknown")
        role = str(getattr(ctx, "studio_role", None) or getattr(ctx, "role", None) or "MEMBER")
        return mid, role

    def _default_taint_check(self, ctx: Any, work: dict[str, Any] | None) -> bool:
        from xcsoa_ext_public_web_kb.route_gate_and_taint import get_active_public_web_turn, work_has_untrusted_web_tape

        turn = get_active_public_web_turn()
        if turn is not None and turn.taint_guard.is_tainted(turn.work_id, turn.work_revision, work_or_messages=work):
            return True
        return bool(work is not None and work_has_untrusted_web_tape(work))

    def authorize_skill_op(self, ctx: Any, phase: str) -> bool:
        """Bound instance method passing `RuntimeToolRegistry` `inspect.ismethod` check."""
        if phase not in ("metadata", "invoke"):
            return False
        mid, _ = self._resolve_member(ctx)
        return bool(mid and mid != "unknown")

    def handle_skill_load(self, ctx: Any, arguments: dict[str, Any], work: dict[str, Any] | None = None) -> dict[str, Any]:
        """Bound instance method executing `skill.load` and sealing `_tessera_view` HMAC + `_dependencies`."""
        mid, _ = self._resolve_member(ctx)
        res = self.vault.load_skill(
            internal_member_id=mid,
            slug_or_handle=str(arguments.get("skill_ref") or arguments.get("slug") or ""),
            level=str(arguments.get("level") or "L1"),
            section=str(arguments.get("section") or ""),
            handle_map=arguments.get("_handle_map"),
        )
        return self._seal_observation(ctx, res, work=work, op="skill.load")

    def handle_skill_create(self, ctx: Any, arguments: dict[str, Any], work: dict[str, Any] | None = None) -> dict[str, Any]:
        """Bound instance method executing `skill.create` with Gate 4, taint lock, and `_tessera_view` sealing."""
        mid, role = self._resolve_member(ctx)
        tainted = self._is_tainted(ctx, work)
        res = self.vault.create_skill(
            caller_internal_member_id=mid,
            caller_role=role,
            skill_slug=str(arguments.get("skill_slug") or arguments.get("slug") or ""),
            trigger_summary=str(arguments.get("trigger_summary") or ""),
            protocol_markdown=str(arguments.get("protocol_markdown") or arguments.get("content") or ""),
            target_domain=str(arguments.get("target_domain") or "PERSONAL"),
            target_member_id=arguments.get("target_member_id"),
            references=arguments.get("references"),
            from_observation_refs=list(arguments.get("from_observation_refs") or ()),
            tainted=tainted,
            explicit_human_override=bool(arguments.get("explicit_human_override") is True),
        )
        return self._seal_observation(ctx, res, work=work, op="skill.create")

    def _seal_observation(
        self,
        ctx: Any,
        payload: dict[str, Any],
        *,
        work: dict[str, Any] | None,
        op: str,
    ) -> dict[str, Any]:
        deps = self._dep_provider(ctx, work) if callable(self._dep_provider) else self._extract_work_deps(work)
        enriched = dict(payload, output_type=L4_RESULT_TYPE, operation=op, _dependencies=deps)
        if self.tessera_source is not None and hasattr(self.tessera_source, "seal_result"):
            return self.tessera_source.seal_result(ctx, enriched)
        return enriched

    def _extract_work_deps(self, work: dict[str, Any] | None) -> list[dict[str, Any]]:
        if not isinstance(work, dict):
            return []
        out: list[dict[str, Any]] = []
        for inp in work.get("inputs") or ():
            if isinstance(inp, dict) and inp.get("source_ref") and inp.get("message_ref"):
                out.append({
                    "source_ref": inp["source_ref"],
                    "message_ref": inp["message_ref"],
                    "message_revision": int(inp.get("message_revision") or 1),
                    "content_sha256": str(inp.get("content_sha256") or ""),
                })
        return out

    def register_on_registry(self, registry: Any) -> tuple[str, str]:
        """Register `skill.load` and `skill.create` as bound host port methods on `RuntimeToolRegistry`."""
        registry.register_result_type(L4_RESULT_TYPE)
        ref_load = registry.register_read(
            tool_key="l4.skill.load",
            tool_ref="skill.load",
            description="三层渐进加载个人/工作室/内置 L4 SKILL.md（L0 目录 -> L1 主规程 <=900t -> L2 切片）",
            argument_contract={"skill_ref": "str", "level": "str?", "section": "str?"},
            input_type="SkillLoadRequest",
            output_type=L4_RESULT_TYPE,
            handler=self.handle_skill_load,
            authorize=self.authorize_skill_op,
            dependencies=(self.vault.load_skill,),
            descriptor_version="v4",
        )
        ref_create = registry.register_read(
            tool_key="l4.skill.create",
            tool_ref="skill.create",
            description="遵循 system_skill_creator_spec 与 Gate 4 校验创建/更新 L4 SKILL.md 并热生效",
            argument_contract={
                "skill_slug": "str",
                "trigger_summary": "str",
                "protocol_markdown": "str",
                "target_domain": "str?",
                "from_observation_refs": "list[str]?",
            },
            input_type="SkillCreateRequest",
            output_type=L4_RESULT_TYPE,
            handler=self.handle_skill_create,
            authorize=self.authorize_skill_op,
            dependencies=(self.vault.create_skill,),
            descriptor_version="v4",
        )
        return ref_load, ref_create


@dataclass
class BrainstormContinuityAnchor:
    """Fold-exempt pinned slot (`WM:brainstorm_skill_spec`, <=320 tokens) surviving multi-turn CTX* foldings."""

    target_problem: str
    confirmed_steps: list[str]
    excluded_antipatterns: list[str]
    open_gap: str = ""
    source_observation_refs: list[str] | None = None

    def to_pinned_slot_markdown(self) -> str:
        steps = "；".join(self.confirmed_steps[:6]) or "待补充"
        anti = "；".join(self.excluded_antipatterns[:6]) or "待补充"
        gap = self.open_gap or "无，已具备创建条件"
        text = (
            f"[WM:{BRAINSTORM_WM_NAME}｜FOLD_EXEMPT_PINNED_SLOT]\n"
            f"- 目标问题：{self.target_problem}\n"
            f"- 已确认步骤：{steps}\n"
            f"- 已排除反例：{anti}\n"
            f"- 待追问唯一缺口：{gap}"
        )
        while _estimate_tokens(text) > BRAINSTORM_SLOT_MAX_TOKENS and len(text) > 120:
            text = text[: int(len(text) * 0.9)].rstrip() + "…"
        return text

    def attach_to_handoff_and_projection(self, handoff_packet: dict[str, Any], projection: dict[str, Any]) -> str:
        """Preserve brainstorm constraints verbatim across CTX* handoff compression and into tail_delta."""
        slot_md = self.to_pinned_slot_markdown()
        handoff_packet["fold_exempt_slots"] = {
            BRAINSTORM_WM_NAME: {
                "fold_exempt": True,
                "target_problem": self.target_problem,
                "confirmed_steps": list(self.confirmed_steps),
                "excluded_antipatterns": list(self.excluded_antipatterns),
                "open_gap": self.open_gap,
                "rendered_md": slot_md,
            }
        }
        projection["_brainstorm_continuity_anchor_md"] = slot_md
        return slot_md


def scan_biweekly_skill_patterns(
    observation_memory: Any,
    *,
    internal_member_id: str,
    min_pattern_count: int = 3,
) -> list[dict[str, Any]]:
    """Biweekly scanner over `dynamic_14d` trajectories proposing L4 Skill brainstorm invitations."""
    data = observation_memory.read_member_dynamic_14d(
        caller_internal_member_id=internal_member_id,
        target_internal_member_id=internal_member_id,
    )
    by_topic: dict[str, list[dict[str, Any]]] = {}
    for trj in data.get("trajectories") or ():
        topic = str(trj.get("topic") or "general")
        by_topic.setdefault(topic, []).append(trj)
    proposals: list[dict[str, Any]] = []
    for topic, items in by_topic.items():
        if len(items) < min_pattern_count:
            continue
        proposals.append({
            "internal_member_id": internal_member_id,
            "topic": topic,
            "observation_count": len(items),
            "suggested_slug": re.sub(r"[^a-z0-9_-]+", "_", topic.lower()).strip("_") or "personal_method",
            "invite_text": f"过去两周你在「{topic}」方向积累了 {len(items)} 条稳定轨迹，要不要一起头脑风暴把这套有效方法沉淀成你的专属 L4 技能？",
        })
    return proposals
