"""Reopen a selected source edition at a candidate's byte interval."""
from contextlib import contextmanager
from hashlib import sha256
from io import BytesIO
from pathlib import PurePosixPath
from zipfile import ZipFile

from .document import arg_keys


@contextmanager
def _selected_bytes(data, member):
    if not member:
        yield BytesIO(data), len(data)
        return
    if not isinstance(member, str) or PurePosixPath(member).is_absolute() or ".." in PurePosixPath(member).parts or "\\" in member:
        raise ValueError("INVALID_MEMBER")
    with ZipFile(BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) > 16384:
            raise ValueError("MEMBER_DIRECTORY_BUDGET")
        found = [entry for entry in entries if entry.filename == member]
        if len(found) != 1 or found[0].is_dir():
            raise ValueError("MEMBER_UNAVAILABLE")
        entry = found[0]
        if (entry.flag_bits & 1 or entry.file_size > 96 << 20
                or entry.file_size > max(4096, 500 * entry.compress_size)):
            raise ValueError("MEMBER_BYTE_BUDGET")
        with archive.open(entry) as stream:
            yield stream, entry.file_size


def read_source_span(data, digest, locator):
    """Verify the recorded span and expose only original bytes read in this run."""
    arg_keys(locator, ("member", "member_sha256", "byte_from", "byte_to_exclusive", "span_sha256"),
             ("byte_from", "byte_to_exclusive", "span_sha256"))
    member = locator.get("member")
    if member is not None and not isinstance(member, str):
        raise ValueError("INVALID_MEMBER")
    first, end = locator["byte_from"], locator["byte_to_exclusive"]
    selected = bytearray()
    span = sha256()
    member_digest = sha256() if member else None
    preview_bytes = 16384
    with _selected_bytes(data, member) as (stream, size):
        if type(first) is not int or type(end) is not int or not 0 <= first < end <= size:
            raise ValueError("SPAN_OUTSIDE_SOURCE")
        offset = 0
        while offset < size:
            block = stream.read(min(65536, size - offset))
            if not block:
                raise ValueError("INCOMPLETE_SOURCE_MEMBER")
            if member_digest is not None:
                member_digest.update(block)
            stop = offset + len(block)
            if offset < end and first < stop:
                part = block[max(0, first-offset):min(len(block),end-offset)]
                span.update(part)
                if len(selected) < preview_bytes:
                    selected.extend(part[:preview_bytes - len(selected)])
            offset = stop
            if member_digest is None and offset >= end:
                break
    observed = member_digest.hexdigest() if member_digest else digest
    if locator.get("member_sha256", observed) != observed:
        raise ValueError("MEMBER_EDITION_MISMATCH")
    if span.hexdigest() != locator["span_sha256"]:
        raise ValueError("NATIVE_SPAN_MISMATCH")
    incomplete = end - first > len(selected)
    value = {"member": member, "member_sha256": observed, "byte_from": first, "byte_to_exclusive": end,
             "span_sha256": span.hexdigest(), "scope": "original_byte_span", "truncated": incomplete}
    try:
        import codecs
        text = codecs.getincrementaldecoder("utf8")().decode(selected, final=not incomplete)
        if "\x00" in text:
            raise ValueError("BINARY_SOURCE")
    except (UnicodeError, ValueError):
        return dict(value, state="NEED_SOURCE", missing=["native encoding or object decoder"])
    return dict(value, state="FOUND", text=text)
