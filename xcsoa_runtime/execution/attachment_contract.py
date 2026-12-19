"""Attachment value projections. CURRENT and disclosure authority stay with C11/P4.

No paths, credentials, SDK session, file reads or network clients live here.
"""
from dataclasses import dataclass, asdict
import hashlib

from xcsoa_runtime.auth import identifier


@dataclass(frozen=True)
class AttachmentBinding:
    artifact_id: str
    artifact_version: int
    payload_ref: str
    sha256: str
    size: int
    file_name: str
    recipient_binding_id: str
    audience_ref: str
    receive_id_type: str
    receive_id: str

    def checked(self):
        if not all(identifier(v) for v in (self.artifact_id, self.payload_ref,
                self.recipient_binding_id, self.audience_ref, self.receive_id)):
            raise ValueError('EXACT_ATTACHMENT_AND_DESTINATION_BINDING_REQUIRED')
        if self.receive_id_type not in ('open_id', 'user_id', 'union_id', 'chat_id'):
            raise ValueError('RECEIVE_ID_TYPE_REQUIRED')
        if type(self.artifact_version) is not int or self.artifact_version < 1:
            raise ValueError('ARTIFACT_VERSION_REQUIRED')
        if type(self.size) is not int or self.size < 1:
            raise ValueError('ATTACHMENT_SIZE_REQUIRED')
        if (type(self.sha256) is not str or len(self.sha256) != 64
                or any(c not in '0123456789abcdef' for c in self.sha256)):
            raise ValueError('ATTACHMENT_HASH_REQUIRED')
        if (type(self.file_name) is not str or not 1 <= len(self.file_name) <= 255
                or self.file_name in ('.', '..')
                or any(c in self.file_name for c in ('/', '\\', '\r', '\n', '\x00'))):
            raise ValueError('FILE_NAME_REQUIRED')
        return self

    def check_bytes(self, body, *, max_bytes):
        self.checked()
        if type(max_bytes) is not int or max_bytes < 1:
            raise ValueError('EXPLICIT_UPLOAD_BYTE_LIMIT_REQUIRED')
        if type(body) is not bytes or len(body) != self.size or len(body) > max_bytes:
            raise ValueError('IMMUTABLE_BOUNDED_BYTES_REQUIRED')
        if hashlib.sha256(body).hexdigest() != self.sha256:
            raise ValueError('ATTACHMENT_BYTES_CHANGED')
        return self

    def as_dict(self):
        return asdict(self.checked())


@dataclass(frozen=True)
class UploadReceipt:
    outcome: str
    file_key: str | None = None
    provider_code: int | None = None
    http_status: int | None = None
    evidence_ref: str | None = None

    def checked(self):
        if self.outcome not in ('CONFIRMED_UPLOADED', 'PROVEN_NOT_UPLOADED', 'UNKNOWN'):
            raise ValueError('UPLOAD_OUTCOME_REQUIRED')
        if self.outcome == 'CONFIRMED_UPLOADED':
            if not identifier(self.file_key) or type(self.provider_code) is not int or self.provider_code != 0:
                raise ValueError('EXPLICIT_UPLOAD_SUCCESS_REQUIRED')
        elif self.file_key is not None:
            raise ValueError('INCONSISTENT_UPLOAD_RECEIPT')
        if self.outcome == 'PROVEN_NOT_UPLOADED' and not identifier(self.evidence_ref):
            raise ValueError('NO_EFFECT_EVIDENCE_REQUIRED')
        if self.http_status is not None and (type(self.http_status) is not int or not 100 <= self.http_status <= 599):
            raise ValueError('HTTP_STATUS_INVALID')
        if self.provider_code is not None and type(self.provider_code) is not int:
            raise ValueError('PROVIDER_CODE_INVALID')
        return self


@dataclass(frozen=True)
class LookupReceipt:
    """Terminal no-effect proof is stronger than a negative search result.

    The trusted host transport supplies evidence for the exact persisted key.
    UNKNOWN/ordinary 404 cannot clear a possible in-flight provider effect.
    """
    request_key: str
    outcome: str
    evidence_ref: str
    external_id: str | None = None
    terminal: bool = False

    def checked(self):
        if not identifier(self.request_key) or not identifier(self.evidence_ref):
            raise ValueError('EXACT_RECONCILIATION_EVIDENCE_REQUIRED')
        if self.outcome not in ('FOUND', 'PROVEN_ABSENT', 'UNKNOWN') or type(self.terminal) is not bool:
            raise ValueError('LOOKUP_OUTCOME_REQUIRED')
        if self.outcome == 'FOUND':
            if not identifier(self.external_id):
                raise ValueError('PROVIDER_OBJECT_REQUIRED')
        elif self.external_id is not None:
            raise ValueError('INCONSISTENT_LOOKUP')
        if self.outcome == 'PROVEN_ABSENT' and not self.terminal:
            raise ValueError('TERMINAL_NO_EFFECT_PROOF_REQUIRED')
        return self
