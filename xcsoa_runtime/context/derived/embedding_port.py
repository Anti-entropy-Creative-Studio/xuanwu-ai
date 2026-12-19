"""Injected offline embedding transport port over authorized Source quote spans.

This module is derived evidence plumbing, not a source of truth, an ACL, a
retrieval ranker, a model qualification or a durable index. The caller must have
already obtained the exact EvidenceMessage objects from the original L1 reader
and M03/fence authorization; nothing here infers permission from supplied text,
anchors or a scope string. A structurally coherent anchor is correlation data,
never proof that a Source body exists, is current or is permitted.

Three deliberately separate states are preserved:

* COMPLETE_INPUT - the supplied input was chunked within budget. It says nothing
  about global Source completeness or about the rest of the conversation.
* INCOMPLETE - the supplied input exceeded the explicit chunk budget. No chunks
  and no silent top-K are returned; the counters still describe every supplied
  message, not just the visited prefix.
* transport success - the exact request was answered once with a structurally
  valid response. It is TRANSPORT_VALIDATED_NOT_MODEL_QUALIFIED: no model
  quality, no Native capability and no embedding qualification is claimed.

Document embedding uses the injected transport. A Host may explicitly bind a
loopback query transport; constructing the port performs no I/O.
"""
from contextlib import contextmanager
from dataclasses import dataclass, field
from uuid import uuid4
from http.client import HTTPConnection, HTTPException
import json
import math
import threading
from weakref import WeakKeyDictionary

from xcsoa_runtime.context.derived.bundle import EvidenceMessage
from xcsoa_runtime.context.derived.util import digest_bytes
from xcsoa_runtime.context.derived.util import digest_value

REQUEST_SCHEMA = "F0_EMBEDDING_REQUEST_V1"
RESPONSE_SCHEMA = "F0_EMBEDDING_RESPONSE_V1"
QUALIFICATION = "TRANSPORT_VALIDATED_NOT_MODEL_QUALIFIED"
AUTHORITY = "DERIVED_CANDIDATE_NOT_SOURCE_OF_TRUTH"
DEFAULT_PREPROCESSING = "F0_EMBED_CHUNK_V1"
MAX_BATCH_CHUNKS = 512
MAX_CHUNK_CHARS = 8000
MAX_CHUNKS = 4096
MAX_DIMENSION = 65536
MAX_SCOPE_CHARS = 512
ANCHOR_REQUIRED = frozenset({"source_ref", "message_ref", "source_version",
                             "message_revision", "content_sha256", "author_id"})
ANCHOR_OPTIONAL = frozenset({"source_receipt_id"})


class EmbeddingInputRejected(ValueError):
    """Caller-supplied input is not a valid chunking or request input."""


class EmbeddingResponseRejected(ValueError):
    """The transport answered with a malformed or inconsistent response."""


class EmbeddingUnavailable(RuntimeError):
    """The transport is absent, failed or explicitly unavailable."""


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _nonblank_text(value, code):
    """Exact bytes preserved; only an all-whitespace string is rejected."""
    if type(value) is not str or not value.strip():
        raise EmbeddingInputRejected(code)
    return value


def _exact_scope(value, code="CHUNK_SCOPE_INVALID"):
    """Nonempty and bounded, never trimmed or normalised to a wider scope.

    A whitespace-only scope stays an opaque string: it can never be treated as
    an implicit global or wildcard scope by this module or its caller.
    """
    if type(value) is not str or not value or len(value) > MAX_SCOPE_CHARS:
        raise EmbeddingInputRejected(code)
    return value


def _exact_int(value, code, *, low, high):
    if type(value) is not int or isinstance(value, bool) or not low <= value <= high:
        raise EmbeddingInputRejected(code)
    return value


def _positive_int(value, code):
    if type(value) is not int or isinstance(value, bool) or value < 1:
        raise EmbeddingInputRejected(code)
    return value


def _lower_hex64(value, code):
    if (type(value) is not str or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)):
        raise EmbeddingInputRejected(code)
    return value


@dataclass(frozen=True)
class LoopbackEmbeddingQuery:
    """One /v1/embeddings request on the explicitly bound local instance."""
    model_id: str
    port: int

    def __post_init__(self):
        _nonblank_text(self.model_id, "EMBEDDING_MODEL_ID_INVALID")
        _exact_int(self.port, "EMBEDDING_PORT_INVALID", low=1, high=65535)

    def fetch(self, query, submission_fence):
        from xcsoa_runtime.tessera.execution_loop import _current_attempt, wait_external

        body = json.dumps({"model": self.model_id, "input": [query]},
                          ensure_ascii=False, separators=(",", ":")).encode()
        active = _current_attempt.get()
        connection = HTTPConnection("127.0.0.1", self.port, timeout=2)
        connection.auto_open = False

        def network(operation):
            try:
                return operation()
            except (OSError, HTTPException) as exc:
                raise EmbeddingUnavailable("F0_QUERY_TRANSPORT_UNAVAILABLE") from exc

        def submit():
            connection.request("POST", "/v1/embeddings", body,
                               {"Content-Type": "application/json"})

        def receive():
            connection.sock.settimeout(30)
            response = connection.getresponse()
            if response.status != 200:
                raise EmbeddingUnavailable("F0_QUERY_HTTP_" + str(response.status))
            raw = response.read(4_000_001)
            if len(raw) > 4_000_000:
                raise EmbeddingUnavailable("F0_QUERY_RESPONSE_TOO_LARGE")
            value = json.loads(raw)
            return value["data"][0]["embedding"]

        try:
            wait_external("WAIT_TOOL_CONNECT", network, connection.connect)
            with submission_fence():
                # The bounded write has no Owner callback. Its completion means the
                # request bytes have actually been sent on this connected socket.
                if active is None:
                    network(submit)
                else:
                    active[2].submit(network, submit).result()
            return wait_external("WAIT_TOOL_RESPONSE", network, receive)
        finally:
            if active is None:
                connection.close()
            else:
                active[2].submit(connection.close).result()


DERIVED_FORMAT = "F0_DETERMINISTIC_SOURCE_SUMMARY_V1"
MAX_EMBED_INPUT_BYTES = 1024 * 1024
MAX_EMBED_CELLS = 262144


@dataclass(frozen=True, repr=False, eq=False)
class _WitnessedOutput:
    """Transient, never serialize. The store consumes only owner-issued results."""
    vectors: tuple = field(repr=False)
    profile_hash: str
    role: str
    format_id: str
    operation_id: str
    lease_id: str
    instance_id: str
    input_sha256: str
    output_sha256: str
    qualification: str = ""

    def receipt(self):
        return dict(operation_id=self.operation_id, lease_id=self.lease_id,
                    instance_id=self.instance_id, profile_hash=self.profile_hash,
                    role=self.role, format_id=self.format_id, input_sha256=self.input_sha256,
                    output_sha256=self.output_sha256,
                    **({"qualification":self.qualification} if self.qualification else {}))

    def __reduce__(self):
        raise TypeError("EMBEDDING_OUTPUT_IS_TRANSIENT")


class WitnessedLoopbackEmbedding(LoopbackEmbeddingQuery):
    """Host binds the same endpoint for inventory, document and query operations."""

    qualification = ""

    def __init__(self, instance_id, port, manifest, operation_owner):
        super().__init__(instance_id, port)
        if not callable(operation_owner) and not callable(getattr(operation_owner,"embedding_operation",None)):
            raise EmbeddingInputRejected("EMBEDDING_ORIGINAL_BUDGET_OWNER_REQUIRED")
        self._manifest = _canonical_json(manifest)
        self.operation_owner = operation_owner
        self._results = WeakKeyDictionary()
        self._result_lock = threading.Lock()

    def consume(self, output, *, role, ephemeral=False):
        with self._result_lock:
            expected = self._results.pop(output, None) if type(output) is _WitnessedOutput else None
            if expected != (role, ephemeral) or output.role != role:
                raise EmbeddingResponseRejected("EMBEDDING_UNISSUED_OR_CONSUMED_RESULT")
        return output

    @property
    def manifest(self):
        return json.loads(self._manifest)

    def _exchange(self, method, path, body, fence):
        from xcsoa_runtime.tessera.execution_loop import _current_attempt, wait_external
        connection = HTTPConnection("127.0.0.1", self.port, timeout=2)
        connection.auto_open = False
        active = _current_attempt.get()

        def submit():
            connection.request(method, path, body, {"Content-Type":"application/json"})

        def receive():
            connection.sock.settimeout(15)
            response = connection.getresponse()
            if method == "GET" and response.status in (404, 405, 408, 502, 503, 504):
                raise EmbeddingUnavailable("F0_QUERY_TRANSPORT_UNAVAILABLE")
            if response.status in (401, 403):
                raise PermissionError("EMBEDDING_ACCESS_DENIED")
            if response.status == 429:
                raise EmbeddingInputRejected("EMBEDDING_BUDGET_REJECTED")
            if response.status != 200:
                raise EmbeddingResponseRejected("EMBEDDING_HTTP_REJECTED")
            data = response.read(8_000_001)
            if len(data) > 8_000_000:
                raise EmbeddingResponseRejected("EMBEDDING_RESPONSE_TOO_LARGE")
            return json.loads(data)

        try:
            try:
                wait_external("WAIT_TOOL_CONNECT", connection.connect)
            except (ConnectionError, TimeoutError) as exc:
                raise EmbeddingUnavailable("F0_QUERY_TRANSPORT_UNAVAILABLE") from exc
            with fence():
                if active is None:
                    submit()
                else:
                    active[2].submit(submit).result()
            # A post-submit transport failure is an unsettled operation; it must
            # propagate through the budget owner, never become a lexical success.
            return wait_external("WAIT_TRANSPORT" if body else "WAIT_TOOL_RESPONSE", receive)
        finally:
            connection.close()

    def _inventory(self, fence, *, raw=False):
        doc = self._exchange("GET", "/api/v1/models", None, fence)
        rows = [inst for model in doc["models"] for inst in model.get("loaded_instances", ())
                if inst.get("id") == self.model_id]
        if not rows:
            raise EmbeddingUnavailable("EMBEDDING_CAPABILITY_UNAVAILABLE")
        if len(rows) != 1:
            raise EmbeddingResponseRejected("EMBEDDING_INSTANCE_AMBIGUOUS")
        row = rows[0]
        if not row.get("embedding_profile") or not row.get("embedding_lease_id"):
            raise EmbeddingUnavailable("EMBEDDING_CAPABILITY_UNAVAILABLE")
        if (_canonical_json(row["embedding_profile"]) != self._manifest
                or type(row["embedding_lease_id"]) is not str
                or not 1 <= len(row["embedding_lease_id"]) <= 256):
            raise EmbeddingResponseRejected("EMBEDDING_INVENTORY_IDENTITY_MISMATCH")
        if raw and row.get("raw_document_format_id") != "F0_RAW_QUOTE_V1":
            raise EmbeddingUnavailable("EMBEDDING_CAPABILITY_UNAVAILABLE")
        return row["embedding_lease_id"]

    def _vectors(self, texts, expected, fence):
        role, fmt, op = expected["role"], expected["format_id"], expected["operation_id"]
        manifest = self.manifest
        body = _canonical_json(dict(model=self.model_id, input=list(texts),
            input_role=role, format_id=fmt, operation_id=op)).encode()
        result = self._exchange("POST", "/v1/embeddings", body, fence)
        rows = result.get("data")
        if type(rows) is not list or len(rows) != len(texts):
            raise EmbeddingResponseRejected("EMBEDDING_RESPONSE_COUNT")
        if any(type(row) is not dict or type(row.get("index")) is not int
               or row["index"] != i for i,row in enumerate(rows)):
            raise EmbeddingResponseRejected("EMBEDDING_RESPONSE_ORDER")
        actual = [row["embedding"] for row in rows]
        vectors = tuple(_finite_vector(row, manifest["dimensions"]) for row in actual)
        expected["input_sha256"] = digest_bytes(_canonical_json(list(texts)).encode())
        expected["output_sha256"] = digest_bytes(_canonical_json(actual).encode())
        if result.get("embedding_witness") != expected:
            raise EmbeddingResponseRejected("EMBEDDING_OPERATION_WITNESS_MISMATCH")
        return vectors, expected["input_sha256"], expected["output_sha256"]

    def process(self, texts, role, fence, *, raw=False):
        if raw:
            task = getattr(fence, "__self__", None)
            if type(task) is not EphemeralTaskVectorIndex or task._backend is not self or task._closed:
                raise EmbeddingInputRejected("RAW_TASK_ORIGINAL_OWNER_REQUIRED")
        manifest = self.manifest
        if role not in ("QUERY", "DOCUMENT"):
            raise EmbeddingInputRejected("EMBEDDING_ROLE_INVALID")
        if (type(texts) is not tuple or not 1 <= len(texts) <= MAX_BATCH_CHUNKS
                or any(type(text) is not str or not text or len(text) > MAX_EMBED_INPUT_BYTES
                       for text in texts) or len(texts)*manifest["dimensions"] > MAX_EMBED_CELLS):
            raise EmbeddingInputRejected("EMBEDDING_BATCH_BUDGET")
        size = sum(len(text.encode()) for text in texts)
        if size > MAX_EMBED_INPUT_BYTES:
            raise EmbeddingInputRejected("EMBEDDING_BATCH_BUDGET")
        with fence():
            pass
        lease = self._inventory(fence, raw=raw)
        op = uuid4().hex
        profile = digest_bytes(self._manifest.encode())
        fmt = manifest["query_format_id" if role == "QUERY" else "document_format_id"]
        if raw and role == "DOCUMENT":
            fmt = "F0_RAW_QUOTE_V1"
        expected = dict(operation_id=op, instance_id=self.model_id, lease_id=lease,
                        profile_hash=profile, role=role, format_id=fmt)
        original_operation = getattr(self.operation_owner, "embedding_operation", None)
        account = (original_operation(op,role,len(texts),size,raw=raw) if callable(original_operation)
                   else self.operation_owner(op,role,len(texts),size))
        with account:
            vectors, input_sha, output_sha = self._vectors(texts, expected, fence)
            if self._inventory(fence, raw=raw) != lease:
                raise EmbeddingResponseRejected("EMBEDDING_LEASE_CHANGED")
            with fence():
                output = _WitnessedOutput(vectors, profile, role, fmt, op, lease, self.model_id,
                                        input_sha, output_sha, self.qualification)
                with self._result_lock:
                    self._results[output] = (role,raw)
                return output


class EphemeralTaskVectorIndex:
    """One Raw owner invocation. Contains no persistence, cache or public vector access."""

    __slots__ = ("_work", "_fence", "_rows", "_closed", "_backend", "_phase", "_messages")

    def __init__(self, owner, work, messages, fence):
        from .retrieval_owner_port import R03ExpandEvidencePort
        from .retrieval_f0 import RetrievalF0Index
        from xcsoa_runtime.tessera.execution_loop import _current_attempt
        phase = _current_attempt.get()
        if (type(owner) is not R03ExpandEvidencePort or phase is None or
                phase[0].workspace.works.get(phase[1].work_id) is not work or
                type(owner.service.retrieval_index) is not RetrievalF0Index):
            raise EmbeddingInputRejected("RAW_TASK_ORIGINAL_OWNER_REQUIRED")
        self._messages = tuple(messages)
        self._phase = phase
        self._backend = owner.service.retrieval_index.backend
        self._work = work["id"]
        self._fence = fence
        self._rows = ()
        self._closed = False

    def __reduce__(self):
        raise TypeError("EPHEMERAL_RAW_VECTOR_PERSISTENCE_FORBIDDEN")

    def clear(self):
        self._closed = True
        self._rows = self._messages = ()
        self._phase = self._backend = self._fence = None

    @contextmanager
    def current(self):
        if self._closed:
            raise EmbeddingInputRejected("RAW_TASK_CLOSED")
        try:
            from .retrieval_f0 import _require_current_attempt
            _require_current_attempt(self._phase)
            with self._fence():
                yield
        except BaseException:
            self.clear()
            raise

    def rank(self, query):
        if self._closed:
            raise EmbeddingInputRejected("RAW_TASK_CLOSED")
        messages = self._messages
        backend = self._backend
        try:
            if (not 1 <= len(messages) <= 64 or type(query) is not str or
                    not 1 <= len(query) <= 256 or
                    (len(messages)+1)*backend.manifest["dimensions"] > MAX_EMBED_CELLS):
                raise EmbeddingInputRejected("RAW_VECTOR_BUDGET")
            if len({msg.message_ref for msg in messages}) != len(messages):
                raise EmbeddingInputRejected("RAW_DUPLICATE_SOURCE")
            docs = backend.process(tuple(msg.text[msg.quote_start:msg.quote_end] for msg in messages),
                                   "DOCUMENT", self.current, raw=True)
            q = backend.process((query,), "QUERY", self.current, raw=True)
            with self.current():
                backend.consume(docs, role="DOCUMENT", ephemeral=True)
                backend.consume(q, role="QUERY", ephemeral=True)
                if docs.profile_hash != q.profile_hash:
                    raise EmbeddingResponseRejected("RAW_PROFILE_CHANGED")
                self._rows = docs.vectors
                def unit(row):
                    norm = math.hypot(*row)
                    return tuple(n/norm for n in row)
                target = unit(q.vectors[0])
                scores = [(math.dist(unit(row), target), msg.message_ref)
                          for msg,row in zip(messages, self._rows)]
                return tuple(ref for _,ref in sorted(scores))
        finally:
            self.clear()


@dataclass(frozen=True)
class EmbeddingModelSpec:
    embedding_model_id: str
    embedding_model_version: str
    vector_dimension: int
    preprocessing_version: str

    def __post_init__(self):
        _nonblank_text(self.embedding_model_id, "EMBEDDING_MODEL_ID_INVALID")
        _nonblank_text(self.embedding_model_version, "EMBEDDING_MODEL_VERSION_INVALID")
        _nonblank_text(self.preprocessing_version, "EMBEDDING_PREPROCESSING_VERSION_INVALID")
        _exact_int(self.vector_dimension, "EMBEDDING_DIMENSION_INVALID",
                   low=1, high=MAX_DIMENSION)

    def to_dict(self):
        return dict(embedding_model_id=self.embedding_model_id,
                    embedding_model_version=self.embedding_model_version,
                    vector_dimension=self.vector_dimension,
                    preprocessing_version=self.preprocessing_version)


def _parse_anchor(anchor_json):
    """Parse the original anchor projection; correlation only, never a grant."""
    if type(anchor_json) is not str or not anchor_json:
        raise EmbeddingInputRejected("CHUNK_ANCHOR_INVALID")
    try:
        anchor = json.loads(anchor_json)
    except (ValueError, TypeError):
        raise EmbeddingInputRejected("CHUNK_ANCHOR_INVALID") from None
    if type(anchor) is not dict or _canonical_json(anchor) != anchor_json:
        raise EmbeddingInputRejected("CHUNK_ANCHOR_NOT_CANONICAL")
    keys = set(anchor)
    if not ANCHOR_REQUIRED <= keys or keys - ANCHOR_REQUIRED - ANCHOR_OPTIONAL:
        raise EmbeddingInputRejected("CHUNK_ANCHOR_KEYS")
    _nonblank_text(anchor["source_ref"], "CHUNK_ANCHOR_SOURCE_REF")
    _nonblank_text(anchor["message_ref"], "CHUNK_ANCHOR_MESSAGE_REF")
    _nonblank_text(anchor["author_id"], "CHUNK_ANCHOR_AUTHOR")
    _positive_int(anchor["source_version"], "CHUNK_ANCHOR_SOURCE_VERSION")
    _positive_int(anchor["message_revision"], "CHUNK_ANCHOR_MESSAGE_REVISION")
    _lower_hex64(anchor["content_sha256"], "CHUNK_ANCHOR_CONTENT_SHA")
    if "source_receipt_id" in anchor:
        _nonblank_text(anchor["source_receipt_id"], "CHUNK_ANCHOR_RECEIPT")
    return anchor


@dataclass(frozen=True)
class SourceEmbeddingChunk:
    chunk_id: str
    scope_ref: str
    source_anchor_json: str
    author_id: str
    thread_id: str | None
    source_start: int
    source_end: int
    text: str
    text_sha256: str
    preprocessing_version: str

    def __post_init__(self):
        _lower_hex64(self.chunk_id, "CHUNK_ID_INVALID")
        _exact_scope(self.scope_ref)
        anchor = _parse_anchor(self.source_anchor_json)
        _nonblank_text(self.author_id, "CHUNK_AUTHOR_INVALID")
        if anchor["author_id"] != self.author_id:
            raise EmbeddingInputRejected("CHUNK_AUTHOR_ANCHOR_MISMATCH")
        if self.thread_id is not None:
            _nonblank_text(self.thread_id, "CHUNK_THREAD_INVALID")
        _exact_int(self.source_start, "CHUNK_SPAN_INVALID", low=0, high=1 << 40)
        if type(self.source_end) is not int or self.source_end <= self.source_start:
            raise EmbeddingInputRejected("CHUNK_SPAN_INVALID")
        if type(self.text) is not str or not self.text:
            raise EmbeddingInputRejected("CHUNK_TEXT_INVALID")
        if self.source_end - self.source_start != len(self.text):
            raise EmbeddingInputRejected("CHUNK_SPAN_TEXT_LENGTH_MISMATCH")
        _lower_hex64(self.text_sha256, "CHUNK_TEXT_SHA_INVALID")
        if digest_bytes(self.text.encode("utf-8")) != self.text_sha256:
            raise EmbeddingInputRejected("CHUNK_TEXT_SHA_INVALID")
        _nonblank_text(self.preprocessing_version, "CHUNK_PREPROCESSING_INVALID")
        expected = _chunk_id(self.scope_ref, anchor, self.source_start, self.source_end,
                             self.text_sha256, self.preprocessing_version)
        if self.chunk_id != expected:
            raise EmbeddingInputRejected("CHUNK_ID_MISMATCH")


@dataclass(frozen=True)
class ChunkBuildResult:
    status: str
    chunks: tuple
    message_count: int
    text_message_count: int
    resource_only_message_refs: tuple
    reason: str | None

    def __post_init__(self):
        if self.status not in ("COMPLETE_INPUT", "INCOMPLETE"):
            raise EmbeddingInputRejected("CHUNK_STATUS_INVALID")
        if type(self.chunks) is not tuple or any(
                type(chunk) is not SourceEmbeddingChunk for chunk in self.chunks):
            raise EmbeddingInputRejected("CHUNK_ROWS_INVALID")
        if self.status == "INCOMPLETE" and self.chunks:
            raise EmbeddingInputRejected("INCOMPLETE_MUST_NOT_PUBLISH_CHUNKS")


@dataclass(frozen=True)
class EmbeddingBatch:
    spec: EmbeddingModelSpec
    chunk_ids: tuple
    vectors: tuple
    qualification: str = QUALIFICATION
    authority: str = AUTHORITY

    def __post_init__(self):
        if type(self.spec) is not EmbeddingModelSpec:
            raise EmbeddingResponseRejected("BATCH_SPEC_REQUIRED")
        self.spec.__post_init__()
        if type(self.chunk_ids) is not tuple or not self.chunk_ids:
            raise EmbeddingResponseRejected("BATCH_IDS_REQUIRED")
        if type(self.vectors) is not tuple or len(self.vectors) != len(self.chunk_ids):
            raise EmbeddingResponseRejected("BATCH_VECTOR_COUNT_MISMATCH")
        for vector in self.vectors:
            if type(vector) is not tuple or len(vector) != self.spec.vector_dimension:
                raise EmbeddingResponseRejected("BATCH_VECTOR_DIMENSION_MISMATCH")
        # Fixed by this port; a caller-supplied DTO argument cannot relabel it
        # as model-qualified or as a Source fact.
        if self.qualification != QUALIFICATION:
            raise EmbeddingResponseRejected("BATCH_QUALIFICATION_FIXED")
        if self.authority != AUTHORITY:
            raise EmbeddingResponseRejected("BATCH_AUTHORITY_FIXED")


def stable_anchor(anchor):
    """Full anchor for storage, minus only the fresh receipt token for identity.

    The receipt is re-issued for unchanged bytes, so including it would churn a
    chunk ID on a pure re-read. Every real source fact stays in the ID input and
    the complete anchor (receipt included) stays in source_anchor_json.
    """
    if type(anchor) is not dict:
        raise EmbeddingInputRejected("CHUNK_ANCHOR_INVALID")
    return {key: value for key, value in anchor.items() if key != "source_receipt_id"}


def _chunk_id(scope_ref, anchor, start, end, text_sha256, preprocessing_version):
    return digest_value(["F0_EMBED_CHUNK_ID_V1", scope_ref, stable_anchor(anchor),
                         start, end, text_sha256, preprocessing_version])


def estimate_chunk_count(span_chars, chunk_chars, overlap_chars):
    """Count windows in a validated Unicode codepoint span, including its tail."""
    if span_chars == 0:
        return 0
    step = chunk_chars - overlap_chars
    return 1 + (max(0, span_chars - chunk_chars) + step - 1) // step


def admitted_windows(messages, *, scope_ref, chunk_chars=800, overlap_chars=80,
                     max_chunks=512):
    """Validate the entire input and count its windows before slicing any body."""
    if type(messages) is not tuple or any(
            type(message) is not EvidenceMessage for message in messages):
        raise EmbeddingInputRejected("ORIGINAL_EVIDENCE_MESSAGES_REQUIRED")
    _exact_scope(scope_ref)
    _exact_int(chunk_chars, "CHUNK_CHARS_INVALID", low=1, high=MAX_CHUNK_CHARS)
    _exact_int(overlap_chars, "CHUNK_OVERLAP_INVALID", low=0, high=chunk_chars - 1)
    _exact_int(max_chunks, "CHUNK_BUDGET_INVALID", low=1, high=MAX_CHUNKS)

    seen, total = set(), 0
    for message in messages:
        key = (message.source_ref, message.message_ref)
        if key in seen:
            raise EmbeddingInputRejected("DUPLICATE_SOURCE_MESSAGE")
        seen.add(key)
        start = message.quote_start
        end = len(message.text) if message.quote_end is None else message.quote_end
        if (type(start) is not int or type(end) is not int
                or not 0 <= start <= end <= len(message.text)):
            raise EmbeddingInputRejected("QUOTE_SPAN_INVALID")
        total += estimate_chunk_count(end - start, chunk_chars, overlap_chars)
    if total > max_chunks:
        return None

    def windows():
        for message in messages:
            position = message.quote_start
            end = len(message.text) if message.quote_end is None else message.quote_end
            while position < end:
                stop = min(position + chunk_chars, end)
                yield message, position, stop
                if stop == end:
                    break
                position += chunk_chars - overlap_chars
    return windows()


def chunk_sources(messages, *, scope_ref, chunk_chars=800, overlap_chars=80,
                  max_chunks=512, preprocessing_version=DEFAULT_PREPROCESSING):
    """Chunk exact authorized quote spans; never widen to file or resource bytes."""
    _nonblank_text(preprocessing_version, "CHUNK_PREPROCESSING_INVALID")
    windows = admitted_windows(messages, scope_ref=scope_ref, chunk_chars=chunk_chars,
                               overlap_chars=overlap_chars, max_chunks=max_chunks)
    resource_only = tuple(message.message_ref for message in messages if not message.text)
    counts = (len(messages), len(messages) - len(resource_only), resource_only)
    if windows is None:
        return ChunkBuildResult("INCOMPLETE", (), *counts, "EMBEDDING_CHUNK_BUDGET_EXCEEDED")

    chunks = []
    prior_message = None
    for message, start, stop in windows:
        if prior_message is not message:
            anchor = message.anchor()
            anchor_json = _canonical_json(anchor)
            prior_message = message
        text = message.text[start:stop]
        text_sha = digest_bytes(text.encode("utf-8"))
        chunks.append(SourceEmbeddingChunk(
            chunk_id=_chunk_id(scope_ref, anchor, start, stop, text_sha, preprocessing_version),
            scope_ref=scope_ref, source_anchor_json=anchor_json, author_id=message.author_id,
            thread_id=message.thread_id, source_start=start, source_end=stop,
            text=text, text_sha256=text_sha, preprocessing_version=preprocessing_version))
    return ChunkBuildResult("COMPLETE_INPUT", tuple(chunks), *counts, None)


def _finite_vector(row, dimension):
    if type(row) is not list or len(row) != dimension:
        raise EmbeddingResponseRejected("EMBEDDING_VECTOR_DIMENSION_MISMATCH")
    vector = []
    for value in row:
        if type(value) is bool or type(value) not in (int, float):
            raise EmbeddingResponseRejected("EMBEDDING_VECTOR_VALUE_INVALID")
        try:
            number = float(value)
        except (OverflowError, ValueError):
            raise EmbeddingResponseRejected("EMBEDDING_VECTOR_VALUE_INVALID") from None
        if not math.isfinite(number):
            raise EmbeddingResponseRejected("EMBEDDING_VECTOR_NOT_FINITE")
        vector.append(number)
    norm = math.hypot(*vector)
    if not math.isfinite(norm) or norm == 0.0:
        raise EmbeddingResponseRejected("EMBEDDING_VECTOR_ZERO_OR_OVERFLOW")
    return tuple(vector)


class TransportEmbeddingAdapter:
    """One injected transport call per batch; no discovery, retry or fallback."""

    def __init__(self, spec, *, transport):
        if type(spec) is not EmbeddingModelSpec:
            raise EmbeddingInputRejected("EMBEDDING_MODEL_SPEC_REQUIRED")
        spec.__post_init__()
        if not callable(transport):
            raise EmbeddingInputRejected("EMBEDDING_TRANSPORT_REQUIRED")
        self.spec = spec
        self.transport = transport

    @classmethod
    def bind_loopback(cls, *, instance_id, port, manifest, operation_owner, native_binding=None):
        from .retrieval_store import validate_embedding_manifest
        validate_embedding_manifest(manifest)
        if manifest["document_format_id"] != DERIVED_FORMAT:
            raise EmbeddingInputRejected("M5_DERIVED_DOCUMENT_FORMAT_REQUIRED")
        if native_binding is None:
            backend = WitnessedLoopbackEmbedding(instance_id, port, manifest, operation_owner)
        else:
            from .native_embedding import PinnedNativeLoopbackEmbedding
            backend = PinnedNativeLoopbackEmbedding(instance_id, port, manifest, operation_owner, native_binding)
        spec = EmbeddingModelSpec(instance_id, manifest["model_artifact_id"],
                                  manifest["dimensions"], manifest["document_format_id"])
        adapter = cls(spec, transport=backend.process)
        adapter.backend = backend
        return dict(embedding_adapter=adapter, embedding_manifest=dict(manifest),
                    query_embedding=backend)

    def _request(self, chunks):
        return dict(schema=REQUEST_SCHEMA,
                    embedding_model_id=self.spec.embedding_model_id,
                    embedding_model_version=self.spec.embedding_model_version,
                    vector_dimension=self.spec.vector_dimension,
                    preprocessing_version=self.spec.preprocessing_version,
                    chunk_ids=[chunk.chunk_id for chunk in chunks],
                    texts=[chunk.text for chunk in chunks])

    def _validate_request(self, chunks):
        if type(chunks) is not tuple or not 1 <= len(chunks) <= MAX_BATCH_CHUNKS:
            raise EmbeddingInputRejected("EMBEDDING_BATCH_SIZE_INVALID")
        if any(type(chunk) is not SourceEmbeddingChunk for chunk in chunks):
            raise EmbeddingInputRejected("EMBEDDING_CHUNK_REQUIRED")
        # Re-run every construction invariant immediately before the call: a
        # frozen dataclass can still be mutated through object.__setattr__, and
        # this also refreshes the typed spec the request is built from.
        self.spec.__post_init__()
        for chunk in chunks:
            chunk.__post_init__()
        scopes = {chunk.scope_ref for chunk in chunks}
        if len(scopes) != 1:
            raise EmbeddingInputRejected("EMBEDDING_MIXED_SCOPE")
        if any(chunk.preprocessing_version != self.spec.preprocessing_version
               for chunk in chunks):
            raise EmbeddingInputRejected("EMBEDDING_PREPROCESSING_MISMATCH")
        ids = [chunk.chunk_id for chunk in chunks]
        if len(set(ids)) != len(ids):
            raise EmbeddingInputRejected("EMBEDDING_DUPLICATE_CHUNK")
        return tuple(ids)

    def _validate_response(self, response, ids, chunks):
        if type(response) is not dict:
            raise EmbeddingResponseRejected("EMBEDDING_RESPONSE_SHAPE")
        if response.get("schema") != RESPONSE_SCHEMA:
            raise EmbeddingResponseRejected("EMBEDDING_RESPONSE_SCHEMA")
        for field, expected in (("embedding_model_id", self.spec.embedding_model_id),
                                ("embedding_model_version", self.spec.embedding_model_version),
                                ("vector_dimension", self.spec.vector_dimension),
                                ("preprocessing_version", self.spec.preprocessing_version)):
            if response.get(field) != expected or type(response.get(field)) is not type(expected):
                raise EmbeddingResponseRejected("EMBEDDING_RESPONSE_" + field.upper())
        returned = response.get("chunk_ids")
        if type(returned) is not list or tuple(returned) != tuple(ids):
            raise EmbeddingResponseRejected("EMBEDDING_RESPONSE_CHUNK_IDS")
        rows = response.get("vectors")
        if type(rows) is not list or len(rows) != len(ids):
            raise EmbeddingResponseRejected("EMBEDDING_RESPONSE_VECTOR_COUNT")
        vectors = tuple(_finite_vector(row, self.spec.vector_dimension) for row in rows)
        return EmbeddingBatch(self.spec, tuple(ids), vectors)

    def embed(self, chunks):
        ids = self._validate_request(chunks)
        request = self._request(chunks)
        try:
            response = self.transport(request)
        except EmbeddingUnavailable:
            raise
        except (TimeoutError, ConnectionError, HTTPException) as exc:
            # Only transport capability failures may enable an independent
            # lexical path. PermissionError, Stop/budget guards, integrity
            # failures and unknown exceptions retain their original type.
            raise EmbeddingUnavailable("EMBEDDING_TRANSPORT_FAILED") from exc
        return self._validate_response(response, ids, chunks)
