"""M02-only Python guard. Not an OS/native sandbox."""
import os,sys,socket
from pathlib import Path
from urllib.parse import urlsplit,unquote
def install(run,root,*,import_only=False):
    run=Path(run).resolve();root=Path(root).resolve();stdlib=Path(os.__file__).resolve().parent;denials=[]
    def below(p,r):return p==r or r in p.parents
    def deny(code):denials.append(code);raise PermissionError(code)
    def locate(p):
        if isinstance(p,int):deny("UNBOUND_FD_EVENT")
        return Path(os.fsdecode(p)).resolve()
    def writable(p):
        if import_only or not below(p,run):deny("M02_WRITE_DENIED")
    def hook(event,args):
        if event=='open':
            p=locate(args[0]);flags=args[2]
            if flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND):writable(p)
            elif not (below(p,stdlib) or below(p,run) or (below(p,root) and not any(x in p.relative_to(root).parts for x in ['.m02-local','evidence','.git','.m01-synthetic','.m02-synthetic']))):deny("M02_READ_DENIED")
        elif event=='sqlite3.connect':
            raw=os.fsdecode(args[0]);name=unquote(urlsplit(raw).path) if raw.startswith('file:') else raw
            if import_only or name==':memory:' or not below(locate(name),run):deny("M02_SQLITE_DENIED")
        elif event in {'os.mkdir','os.remove','os.rmdir','os.chmod','os.chown','os.utime'}:writable(locate(args[0]))
        elif event in {'os.rename','os.link'}:writable(locate(args[0]));writable(locate(args[1]))
        elif event=='os.symlink':writable(locate(args[1]))
        # asyncio's anonymous AF_UNIX self-pipe; bind/connect/DNS remain denied.
        elif event=='socket.__new__' and not import_only and args[1]==socket.AF_UNIX and args[2]==socket.SOCK_STREAM and args[3]==0:pass
        elif event.startswith(('socket.','subprocess.','ctypes.')) or event in {'os.system','os.fork','os.posix_spawn','os.exec','os.kill','os.putenv','os.unsetenv'}:deny("M02_NETWORK_PROCESS_ENV_DENIED")
    sys.addaudithook(hook)
    return denials
