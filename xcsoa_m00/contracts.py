"""Pinned, lazy logical schema selection; never fetch a schema URL.

CP1 is a merged delivery, not a third directory to overlay by filename order.
Unchanged Delta definitions and CP1 replacements share ONE logical namespace.
Only the reviewed M00 schema closure is exposed; no domain registrars run here.
"""
import copy
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


class ContractError(ValueError):
    """Safe error codes never include input values or private file contents."""


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ContractError("DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def parse_json(raw):
    try:
        return json.loads(raw, object_pairs_hook=_unique_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(
                              ContractError("NON_FINITE_JSON")))
    except (ValueError, UnicodeError) as error:
        if isinstance(error, ContractError):
            raise
        raise ContractError("INVALID_JSON") from None


def _bounded_path(root, relative):
    p = PurePosixPath(relative)
    if p.is_absolute() or not p.parts or any(x in ("..", ".") for x in p.parts):
        raise ContractError("INVALID_CONTRACT_PATH")
    candidate = root
    for part in p.parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise ContractError("CONTRACT_SYMLINK_REJECTED")
    if root not in candidate.resolve().parents:
        raise ContractError("CONTRACT_PATH_ESCAPE")
    return candidate


@dataclass(frozen=True)
class SelectedSchema:
    name: str
    layer: str
    package: str
    relative_path: str
    sha256: str
    schema: dict


class ContractCatalog:
    """Read-only catalog from an operator-reviewed binding; no runtime path input.

    Hash pinning detects drift relative to this local binding, not independent
    historical certification. No cache is allowed to hide changed input bytes.
    """
    def __init__(self, binding):
        self._binding = copy.deepcopy(binding)
        if binding.get("format_version") != 1 or binding.get("stage") != "M00":
            raise ContractError("UNSUPPORTED_BINDING")
        self._roots = {k: Path(v) for k, v in binding["roots"].items()}
        if set(self._roots) != {"FULL_V1", "CP1", "FREEZE"}:
            raise ContractError("INVALID_ROOT_BINDING")
        for root in self._roots.values():
            if not root.is_absolute() or not root.is_dir() or root.is_symlink():
                raise ContractError("INVALID_ROOT_BINDING")
            if any(p.is_symlink() for p in root.parents):
                raise ContractError("ROOT_SYMLINK_REJECTED")
        self._pins = binding["sha256"]
        self._allowed = tuple(binding["schema_allowlist"])
        if len(set(self._allowed)) != len(self._allowed):
            raise ContractError("DUPLICATE_SCHEMA_BINDING")
        for package, entries in self._pins.items():
            for relative in entries:
                self._read(package, relative)
        self._manifest = self.document("CP1", "MANIFEST.json")
        receipt = self.document("CP1", "PATCH_RECEIPT.json")
        manifest = self.document("CP1", "04_SCHEMA_DELTA/SCHEMA_CHANGE_MANIFEST.json")
        changes = self.document("CP1", "12_CONTRACT_PATCH/CHANGED_FILES.json")
        self._receipt = receipt
        self._cp1_names = set(changes["changed_schemas"])
        self._overlay = {}
        for entry in manifest["schemas"]:
            name = entry["schema"]
            if name in self._overlay or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name):
                raise ContractError("AMBIGUOUS_SCHEMA_NAME")
            if entry["target"] != "10_SCHEMAS/" + name + ".schema.json":
                raise ContractError("UNEXPECTED_SCHEMA_TARGET")
            if entry["operation"] not in {"ADD_ALIAS", "ADD_DEFINITION",
                                           "ADD_THIN_CONFIG_CONTRACT", "REPLACE_DEFINITION"}:
                raise ContractError("UNSUPPORTED_OVERLAY_OPERATION")
            self._overlay[name] = entry
        revision = "CP1-2026-09-20"
        if (self._manifest["revision"] != revision or manifest["revision"] != revision
                or changes["patch_revision"] != revision
                or receipt["patch_id"] != "XCSOA-CP1-20260920"):
            raise ContractError("NON_CANONICAL_PACKAGE")
        package_hashes = {x["path"]: x["sha256"] for x in self._manifest["files"]}
        for name, digest in self._pins["CP1"].items():
            if name != "MANIFEST.json" and package_hashes.get(name) != digest:
                raise ContractError("PACKAGE_MANIFEST_MISMATCH")
        for name, digest in self._pins["FREEZE"].items():
            if receipt["original_inputs"].get(name) != digest:
                raise ContractError("FREEZE_BINDING_MISMATCH")
        phase = self.document("CP1", "13_CODEX_IMPLEMENTATION/PHASE_INDEX.json")
        m00 = next(x for x in phase["phases"] if x["phase_id"] == "M00")
        for name, digest in m00["baseline_contract_sha256"].items():
            if self._pins["FULL_V1"].get(name) != digest:
                raise ContractError("BASELINE_CONTRACT_MISMATCH")
        for name in self._allowed:
            self.select(name)

    @classmethod
    def from_file(cls, path):
        return cls(parse_json(Path(path).read_bytes()))

    def _read(self, package, relative):
        try:
            digest = self._pins[package][relative]
            path = _bounded_path(self._roots[package], relative)
            raw = path.read_bytes()
        except (KeyError, OSError):
            raise ContractError("CONTRACT_NOT_BOUND_OR_MISSING") from None
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ContractError("CONTRACT_HASH_MISMATCH")
        return raw

    def document(self, package, relative):
        return parse_json(self._read(package, relative))

    def select(self, name):
        if name not in self._allowed:
            raise ContractError("SCHEMA_OUTSIDE_M00_BINDING")
        relative = "10_SCHEMAS/" + name + ".schema.json"
        if name in self._overlay:
            entry = self._overlay[name]
            if entry["operation"] == "REPLACE_DEFINITION":
                raw = self._read("FULL_V1", relative)
                if hashlib.sha256(raw).hexdigest() != entry["baseline_sha256"]:
                    raise ContractError("OVERLAY_BASELINE_MISMATCH")
            elif relative in self._pins["FULL_V1"]:
                raise ContractError("ADD_WOULD_REPLACE_BASELINE")
            package = "CP1"
            relative = "04_SCHEMA_DELTA/" + name + ".schema.json"
            layer = "CP1_PATCH" if name in self._cp1_names else "CURRENT_MERGED_DELTA"
        else:
            package, layer = "FULL_V1", "FULL_V1_BASELINE"
        raw = self._read(package, relative)
        schema = parse_json(raw)
        if schema.get("title") != name:
            raise ContractError("SCHEMA_IDENTITY_MISMATCH")
        return SelectedSchema(name, layer, package, relative,
                              hashlib.sha256(raw).hexdigest(), schema)

    def resolve_ref(self, reference):
        """Resolve registered IDs only, including old baseline IDs, without I/O URLs.

        The baseline ID of a replaced schema resolves to its effective definition.
        Local JSON-pointer fragments are permitted on these exact registered IDs.
        """
        if not isinstance(reference, str):
            raise ContractError("INVALID_REFERENCE")
        base, _, fragment = reference.partition("#")
        matches = []
        for name in self._allowed:
            selected = self.select(name)
            ids = {selected.schema.get("$id")}
            relative = "10_SCHEMAS/" + name + ".schema.json"
            if relative in self._pins["FULL_V1"]:
                ids.add(self.document("FULL_V1", relative).get("$id"))
            if base in ids:
                matches.append(selected.schema)
        if len(matches) != 1:
            raise ContractError("UNBOUND_SCHEMA_REFERENCE")
        node = matches[0]
        if fragment:
            if not fragment.startswith("/"):
                raise ContractError("UNSUPPORTED_SCHEMA_FRAGMENT")
            try:
                for part in fragment[1:].split("/"):
                    key = part.replace("~1", "/").replace("~0", "~")
                    node = node[int(key)] if isinstance(node, list) else node[key]
            except (KeyError, IndexError, ValueError, TypeError):
                raise ContractError("UNRESOLVED_SCHEMA_FRAGMENT") from None
        return copy.deepcopy(node)

    def readiness_states(self):
        expected = {"implementation": "READY_FOR_ISOLATED_IMPLEMENTATION",
                    "live_enablement": "LIVE_ENABLEMENT_BLOCKED",
                    "global_certification": "GLOBAL_CERTIFICATION_PENDING"}
        current = self.document("CP1", "PATCH_RECEIPT.json")["statuses"]
        if current != expected:
            raise ContractError("UNEXPECTED_READINESS_CONTRACT")
        return dict(current)

    def summary(self):
        return {"stage_id": "M00", "readiness": self.readiness_states(),
                "selection": [{"name": s.name, "layer": s.layer,
                               "package": s.package, "path": s.relative_path,
                               "sha256": s.sha256}
                              for s in (self.select(n) for n in self._allowed)],
                "live_authorized": False}
