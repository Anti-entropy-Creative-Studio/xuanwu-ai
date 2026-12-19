"""Research-source permissions provided by the host for one exact edition."""

GENERATIONS = {
    "r021.pdf.blocks.v1": "pdf-block",
    "r021.stem.1": "stem",
    "r021-hum.1": "humanities",
}


def require_package_scope(policy, manifest, package):
    if not isinstance(policy, dict) or policy.get("purpose") != "research_read":
        raise PermissionError("REVIEWED_SOURCE_PROFILE_REQUIRED")
    reviewed = policy.get("package_editions", {})
    if (policy.get("source_ref") != manifest["source_ref"]
            or policy.get("family") != GENERATIONS[manifest["parse_generation"]]
            or reviewed.get(package["artifact_id"]) != package["sha256"]):
        raise PermissionError("REVIEWED_SOURCE_OR_PACKAGE_MISMATCH")


def _selected_pages(operation, target):
    first = target.get("start", 1) if operation in {"find","find_blocks"} else target.get("page")
    count = target.get("page_limit", 4) if operation in {"find","find_blocks"} else 1
    if type(first) is int and first > 0 and type(count) is int and 1 <= count <= 32:
        return range(first, first + count)
    return ()


def _pdf_read(grant, operation, target, page_navigation):
    profile = grant.get("source_profile")
    if profile not in {"native_text", "score_geometry", "mixed_chapter"}:
        return None, None
    if page_navigation or operation in {"preview", "pdf_geometry"}:
        return "pdf_geometry", {k: target[k] for k in ("page",) if k in target}
    if operation == "objects":
        return operation, target  # Object types and bounding boxes only.
    if profile == "score_geometry":
        return None, None
    selected = _selected_pages(operation, target)
    if not selected:
        return None, None
    if profile == "mixed_chapter":
        if (grant.get("chapter_license") not in {"CC BY 3.0", "CC BY 4.0"}
                or not all(n in grant.get("pages", ()) for n in selected)):
            return None, None
    if operation == "pdf_block":
        return operation, dict(target, enforce_author_text=True)
    if operation in {"read", "find", "find_blocks", "glyphs"}:
        # A page-wide operation can reveal third-party captions outside an
        # admitted block. The host selects wholly readable pages separately.
        if all(n in grant.get("whole_text_pages", ()) for n in selected):
            return operation, target
    if operation in {"render", "corroborate"}:
        if all(n in grant.get("visual_pages", ()) for n in selected):
            return operation, target
    return None, None


def allowed_read(grant, operation, target, *, generation=None, page_navigation=False):
    """Return an approved native operation, or leave the object at its locator."""
    if not isinstance(grant, dict) or grant.get("purpose") != "research_read" or operation is None:
        return None, None
    family = grant.get("family")
    if generation in GENERATIONS and family != GENERATIONS[generation]:
        return None, None
    if family == "pdf-block":
        return _pdf_read(grant, operation, target, page_navigation)
    if family == "stem":
        if operation != "source_span":
            return None, None
        member = target.get("member") or grant.get("standalone_member")
        members = grant.get("members", {})
        if not member or members.get(member) != "native":
            return None, None
        if member == grant.get("standalone_member"):
            target = dict(target)
            target.pop("member", None)
        return operation, target
    if family == "humanities" and grant.get("source_profile") == "native":
        if operation not in {"source_span", "pdf_block", "pdf_geometry"}:
            return operation, target
    return None, None
