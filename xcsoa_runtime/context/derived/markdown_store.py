"""Real UTF-8 Markdown files with atomic replace and versioned publish paths.

Cache publishes `<bundle>-<sha>.md`; a refresh therefore writes a new path and
never overwrites a healthy current file before the SQLite commit. Legacy
`<bundle>.md` remains readable for existing local artifacts and tests.
"""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import tempfile

from xcsoa_runtime.context.derived.util import digest_bytes
from xcsoa_runtime.context.derived.util import hex64

_NAME = re.compile(r"^([0-9a-f]{64})\.md$")
_VERSIONED = re.compile(r"^([0-9a-f]{64})-([0-9a-f]{64})\.md$")


class MarkdownMissing(FileNotFoundError):
    pass


class MarkdownChanged(ValueError):
    pass


@dataclass(frozen=True)
class MarkdownArtifact:
    bundle_id: str
    relpath: str
    path: Path
    text: str
    sha256: str
    size: int
    created: bool
    unchanged: bool


def _read_markdown(path):
    from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
    reads = current_source_read_meter()
    if reads is None:
        return path.read_bytes()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb', buffering=0) as stream:
        size = os.fstat(stream.fileno()).st_size
        reads.reserve(size)
        raw = stream.read(size)
        reads.cost['file_reads'] += 1
        reads.cost['file_bytes'] += len(raw)
        if len(raw) != size or os.fstat(stream.fileno()).st_size != size:
            raise MarkdownChanged('MARKDOWN_SIZE_CHANGED')
        return raw


class MarkdownStore:
    def __init__(self, root):
        self.root = Path(root)
        if not self.root.is_absolute():
            raise ValueError("ABSOLUTE_MARKDOWN_ROOT_REQUIRED")
        for part in (self.root, *self.root.parents):
            if part.is_symlink():
                raise ValueError("MARKDOWN_SYMLINK_REJECTED")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.md_dir = self.root / "summaries"
        self.md_dir.mkdir(mode=0o700, exist_ok=True)

    def _relpath(self, relpath):
        if type(relpath) is not str:
            raise ValueError("MARKDOWN_RELPATH_INVALID")
        if not (relpath.startswith("summaries/")
                and relpath.count("/") == 1
                and (_NAME.match(relpath.split("/", 1)[1])
                     or _VERSIONED.match(relpath.split("/", 1)[1]))):
            raise ValueError("MARKDOWN_PATH_SCOPE")
        target = self.root / relpath
        if target.parent != self.md_dir or target.is_symlink():
            raise ValueError("MARKDOWN_PATH_SCOPE")
        return target

    def _target(self, bundle_id):
        if not hex64(bundle_id):
            raise ValueError("MARKDOWN_BUNDLE_ID_INVALID")
        target = self.md_dir / (bundle_id + ".md")
        if target.parent != self.md_dir or target.is_symlink():
            raise ValueError("MARKDOWN_PATH_SCOPE")
        return target

    def _versioned_target(self, bundle_id, sha256):
        if not hex64(bundle_id) or not hex64(sha256):
            raise ValueError("MARKDOWN_IDENTITY_INVALID")
        target = self.md_dir / (bundle_id + "-" + sha256 + ".md")
        if target.parent != self.md_dir or target.is_symlink():
            raise ValueError("MARKDOWN_PATH_SCOPE")
        return target

    def _write_target(self, target, bundle_id, text):
        if type(text) is not str:
            raise ValueError("MARKDOWN_TEXT_REQUIRED")
        try:
            raw = text.encode("utf-8")
        except UnicodeError:
            raise ValueError("MARKDOWN_UTF8_INVALID") from None
        existed = target.exists()
        if existed:
            current = _read_markdown(target)
            if current == raw:
                return MarkdownArtifact(bundle_id, str(target.relative_to(self.root)),
                    target, text, digest_bytes(raw), len(raw), False, True)
        fd, temp_name = tempfile.mkstemp(prefix=".f0-", suffix=".tmp", dir=self.md_dir)
        temp = Path(temp_name)
        try:
            getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, target)
            directory = os.open(self.md_dir, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if temp.exists():
                temp.unlink()
        return MarkdownArtifact(bundle_id, str(target.relative_to(self.root)),
            target, text, digest_bytes(raw), len(raw), not existed, False)

    def write(self, bundle_id, text):
        return self._write_target(self._target(bundle_id), bundle_id, text)

    def write_versioned(self, bundle_id, text):
        if type(text) is not str:
            raise ValueError("MARKDOWN_TEXT_REQUIRED")
        sha = digest_bytes(text.encode("utf-8"))
        return self._write_target(self._versioned_target(bundle_id, sha),
                                  bundle_id, text)

    def write_relpath(self, relpath, text):
        target = self._relpath(relpath)
        bundle_id = (_VERSIONED.match(target.name) or _NAME.match(target.name)).group(1)
        return self._write_target(target, bundle_id, text)

    def _read_target(self, target, bundle_id):
        if not target.is_file():
            raise MarkdownMissing(bundle_id)
        raw = _read_markdown(target)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise MarkdownChanged("MARKDOWN_NOT_UTF8") from None
        return MarkdownArtifact(bundle_id, str(target.relative_to(self.root)),
            target, text, digest_bytes(raw), len(raw), False, False)

    def read(self, bundle_id):
        return self._read_target(self._target(bundle_id), bundle_id)

    def read_relpath(self, relpath):
        target = self._relpath(relpath)
        match = _VERSIONED.match(target.name) or _NAME.match(target.name)
        return self._read_target(target, match.group(1))

    def remove_relpath(self, relpath):
        target = self._relpath(relpath)
        if target.is_file() and not target.is_symlink():
            target.unlink(missing_ok=True)

    def verify(self, bundle_id, expected_sha256, expected_text=None):
        artifact = self.read(bundle_id)
        if artifact.sha256 != expected_sha256:
            raise MarkdownChanged("MARKDOWN_SHA256_MISMATCH")
        if expected_text is not None and artifact.text != expected_text:
            raise MarkdownChanged("MARKDOWN_BODY_MISMATCH")
        return artifact

    def list_entries(self):
        if not self.md_dir.is_dir():
            return ()
        rows = []
        for entry in self.md_dir.iterdir():
            if not entry.is_file() or entry.is_symlink():
                continue
            match = _VERSIONED.match(entry.name)
            if match:
                rows.append((match.group(1), str(entry.relative_to(self.root)), match.group(2)))
                continue
            match = _NAME.match(entry.name)
            if match:
                rows.append((match.group(1), str(entry.relative_to(self.root)), None))
        return tuple(sorted(rows))

    def list_ids(self):
        return tuple(sorted({row[0] for row in self.list_entries()}))

    def temporary_files(self):
        if not self.md_dir.is_dir():
            return ()
        return tuple(sorted(entry.name for entry in self.md_dir.iterdir()
                            if entry.is_file() and not entry.is_symlink()
                            and entry.name.startswith(".f0-")
                            and entry.name.endswith(".tmp")))

    def orphans(self, referenced_ids):
        if type(referenced_ids) not in (set, frozenset, tuple, list):
            raise ValueError("REFERENCED_IDS_REQUIRED")
        referenced = set(referenced_ids)
        return tuple(bundle_id for bundle_id in self.list_ids()
                     if bundle_id not in referenced)

    def orphan_relpaths(self, referenced_relpaths):
        if type(referenced_relpaths) not in (set, frozenset, tuple, list):
            raise ValueError("REFERENCED_PATHS_REQUIRED")
        referenced = set(referenced_relpaths)
        return tuple(row[1] for row in self.list_entries() if row[1] not in referenced)

    def cleanup_orphan_relpaths(self, referenced_relpaths, *, dry_run=False):
        if type(dry_run) is not bool:
            raise ValueError("DRY_RUN_BOOL_REQUIRED")
        removed = []
        for relpath in self.orphan_relpaths(referenced_relpaths):
            if not dry_run:
                self._relpath(relpath).unlink(missing_ok=True)
            removed.append(relpath)
        for name in self.temporary_files():
            if not dry_run:
                (self.md_dir / name).unlink(missing_ok=True)
        return tuple(removed)

    def cleanup_orphans(self, referenced_ids, *, dry_run=False):
        if type(dry_run) is not bool:
            raise ValueError("DRY_RUN_BOOL_REQUIRED")
        removed = []
        for bundle_id in self.orphans(referenced_ids):
            target = self._target(bundle_id)
            if not dry_run and target.is_file():
                target.unlink(missing_ok=True)
            removed.append(bundle_id)
        for name in self.temporary_files():
            if not dry_run:
                (self.md_dir / name).unlink(missing_ok=True)
        return tuple(removed)

    def cleanup_missing_references(self, referenced_relpaths):
        return tuple(relpath for relpath in referenced_relpaths
                     if not self._relpath(relpath).is_file())
