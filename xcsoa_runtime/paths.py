import os,stat
from pathlib import Path
from .errors import AdmissionError
class BoundRoot:
    def __init__(self,path,current_run):
        self.path=Path(path);self.current_run=Path(current_run)
        if self.current_run.parent!=Path(__file__).resolve().parents[1]/".m02-synthetic":raise AdmissionError("INVALID_CURRENT_RUN_BINDING")
        if not self.path.is_absolute() or ".." in self.path.parts or not self.current_run.is_absolute():raise AdmissionError("ROOT_UNBOUND")
        if self.path!=self.current_run and self.current_run not in self.path.parents:raise AdmissionError("OUTSIDE_SYNTHETIC_RUN")
        self.identity=self._observe()
    def _observe(self):
        for p in [self.path,*self.path.parents]:
            if p.is_symlink():raise AdmissionError("SYMLINK_ROOT")
        fd=os.open(self.path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            s=os.fstat(fd);named=os.stat(self.path,follow_symlinks=False)
            if (s.st_dev,s.st_ino)!=(named.st_dev,named.st_ino):raise AdmissionError("ROOT_REBOUND")
            if s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)&0o077:raise AdmissionError("ROOT_PROTECTION")
            return (s.st_dev,s.st_ino,s.st_uid,stat.S_IMODE(s.st_mode))
        finally:os.close(fd)
    def check(self):
        if self._observe()!=self.identity:raise AdmissionError("ROOT_IDENTITY_OR_PROTECTION_DRIFT")
    def child(self,name):
        self.check()
        if type(name) is not str or not name or '/' in name or name in ('.','..'):raise AdmissionError("INVALID_CHILD")
        p=self.path/name
        if p.is_symlink():raise AdmissionError("SYMLINK_CHILD")
        return p
