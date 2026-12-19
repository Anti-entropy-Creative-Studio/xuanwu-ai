from dataclasses import dataclass
from enum import Enum
class Ownership(str,Enum):
    OWNED="OWNED"
    BORROWED="BORROWED"
@dataclass(frozen=True)
class Resource:
    name: str
    value: object
    ownership: Ownership=Ownership.BORROWED
class SafeLog:
    def __init__(self):self.events=[];self.authorization_events=[]
    def info(self,*args):self.events.append("INFO")
    def warning(self,*args):self.events.append("WARNING")
    def error(self,*args):self.events.append("ERROR")
    def exception(self,*args):self.events.append("ERROR")
    def authorization(self,record):
        # Existing process-local evidence seam; refs/codes only, never plaintext.
        fields={"request_id","principal_ref","conversation_ref","policy_revision","owner_component","milestone","operation","outcome","reason_code"}
        if type(record) is not dict or set(record)!=fields:raise ValueError("INVALID_AUTHORIZATION_AUDIT")
        if any(type(v) not in (str,int,type(None)) or (type(v) is str and len(v)>128) for v in record.values()):raise ValueError("INVALID_AUTHORIZATION_AUDIT")
        self.authorization_events.append(dict(record))
class EvidenceBundle:
    def __init__(self,text="",images=None):self.text=text;self.images=images or []
    def as_document_text(self):return self.text
