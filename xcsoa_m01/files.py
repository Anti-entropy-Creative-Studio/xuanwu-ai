"""Descriptor-relative regular-file capture; no symlink/path-prefix authorization."""
import contextlib
import errno
import hashlib
import json
import os
import stat
from pathlib import Path
from .policy import fd_path

class BackupError(ValueError): pass

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()

def digest(value): return hashlib.sha256(canonical(value)).hexdigest()

def parts(relative):
    if not isinstance(relative,str) or relative.startswith("/"):
        raise BackupError("INVALID_RELATIVE_PATH")
    items=relative.split("/")
    if not items or any(x in ("",".","..") for x in items):
        raise BackupError("INVALID_RELATIVE_PATH")
    return items

def identity(s): return (s.st_dev,s.st_ino)
def stamp(s): return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)

def regular(s):
    if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
        raise BackupError("NONREGULAR_OR_INODE_ALIAS")

class Directory:
    def __init__(self,path):
        self.path=Path(path)
        if not self.path.is_absolute() or ".." in self.path.parts:
            raise BackupError("ROOT_NOT_ABSOLUTE")
        fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY)
        current=Path("/")
        try:
            for item in self.path.parts[1:]:
                current=current/item
                with fd_path(current):
                    nxt=os.open(item,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                expected=os.stat(item,dir_fd=fd,follow_symlinks=False)
                if identity(expected)!=identity(os.fstat(nxt)):
                    os.close(nxt); raise BackupError("DIRECTORY_IDENTITY_CHANGED")
                os.close(fd);fd=nxt
            self.fd=fd;self.initial=identity(os.fstat(fd))
        except BaseException:
            os.close(fd);raise
    def close(self):
        if self.fd is not None: os.close(self.fd); self.fd=None
    def __enter__(self): return self
    def __exit__(self,*_): self.close()
    def check(self):
        if identity(os.fstat(self.fd))!=self.initial:
            raise BackupError("ROOT_IDENTITY_CHANGED")
        # Reopen full ancestry; descriptor stays the authoritative I/O anchor.
        with Directory(self.path) as live:
            if live.initial!=self.initial: raise BackupError("ROOT_PATH_REBOUND")
    @contextlib.contextmanager
    def parent(self,relative,create=False):
        items=parts(relative);fd=os.dup(self.fd);current=self.path
        try:
            for item in items[:-1]:
                current=current/item
                if create:
                    try:
                        with fd_path(current): os.mkdir(item,0o700,dir_fd=fd)
                    except FileExistsError: pass
                with fd_path(current):
                    nxt=os.open(item,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                if identity(os.stat(item,dir_fd=fd,follow_symlinks=False))!=identity(os.fstat(nxt)):
                    os.close(nxt);raise BackupError("PARENT_IDENTITY_CHANGED")
                os.close(fd);fd=nxt
            yield fd,items[-1],self.path/relative
        finally: os.close(fd)
    def stat(self,relative):
        with self.parent(relative) as (p,n,_):
            try: return os.stat(n,dir_fd=p,follow_symlinks=False)
            except FileNotFoundError: return None
    @contextlib.contextmanager
    def opened(self,relative,write=False):
        with self.parent(relative,create=write) as (p,n,path):
            expected=None if write else os.stat(n,dir_fd=p,follow_symlinks=False)
            if expected is not None: regular(expected)
            flags=os.O_NOFOLLOW | (os.O_WRONLY|os.O_CREAT|os.O_EXCL if write else os.O_RDONLY)
            with fd_path(path): fd=os.open(n,flags,0o600,dir_fd=p)
            try:
                now=os.fstat(fd);regular(now)
                if expected is not None and stamp(expected)!=stamp(now):
                    raise BackupError("OPEN_IDENTITY_MISMATCH")
                if identity(os.stat(n,dir_fd=p,follow_symlinks=False))!=identity(now):
                    raise BackupError("OPEN_PATH_REBOUND")
                yield fd
                if identity(os.stat(n,dir_fd=p,follow_symlinks=False))!=identity(os.fstat(fd)):
                    raise BackupError("OPEN_PATH_REBOUND")
            finally: os.close(fd)
    def read(self,relative):
        with self.opened(relative) as fd:
            before=stamp(os.fstat(fd));chunks=[]
            while True:
                data=os.read(fd,65536)
                if not data:break
                chunks.append(data)
            if before!=stamp(os.fstat(fd)):raise BackupError("READ_SOURCE_CHANGED")
            return b"".join(chunks)
    def write_new(self,relative,data):
        with self.opened(relative,True) as fd:
            view=memoryview(data)
            while view:
                size=os.write(fd,view)
                if not size:raise BackupError("SHORT_WRITE")
                view=view[size:]
            os.fsync(fd)
    def copy(self,source_relative,dest,dest_relative,checkpoint=lambda _:None):
        with self.opened(source_relative) as src:
            before=stamp(os.fstat(src));h=hashlib.sha256();total=0
            with dest.opened(dest_relative,True) as target:
                if identity(os.fstat(src))==identity(os.fstat(target)):
                    raise BackupError("SOURCE_DESTINATION_INODE_ALIAS")
                while True:
                    checkpoint("copy_chunk")
                    data=os.read(src,65536)
                    if not data:break
                    h.update(data);total+=len(data);view=memoryview(data)
                    while view:
                        size=os.write(target,view)
                        if not size:raise BackupError("SHORT_WRITE")
                        view=view[size:]
                os.fsync(target)
                checkpoint("file_fsynced")
            if before!=stamp(os.fstat(src)):raise BackupError("SOURCE_CHANGED")
        readback=hashlib.sha256(dest.read(dest_relative)).hexdigest()
        if readback!=h.hexdigest():raise BackupError("READBACK_MISMATCH")
        with dest.parent(dest_relative) as (parent_fd,_,__):
            try:os.fsync(parent_fd)
            except OSError as error:
                if error.errno not in (errno.EINVAL,errno.ENOTSUP):raise
        checkpoint("readback_checked")
        return {"path":dest_relative,"bytes":total,"sha256":readback}
    def sync(self):
        try:os.fsync(self.fd);return "FSYNC_EXECUTED"
        except OSError as e:
            if e.errno in (errno.EINVAL,errno.ENOTSUP):return "DIRECTORY_FSYNC_UNSUPPORTED"
            raise
    def mkdir_new(self,name):
        with self.parent(name) as (p,n,path):
            with fd_path(path):os.mkdir(n,0o700,dir_fd=p)
        return Directory(self.path/name)
