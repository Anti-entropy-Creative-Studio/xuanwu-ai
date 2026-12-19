"""Existing compatibility is read-only; DDL is a distinct synthetic operation."""
import os,sqlite3
from pathlib import Path
from .errors import AdmissionError
from .paths import BoundRoot
SYNTHETIC_SCHEMA_VERSION=2002
from .legacy_schema import SCHEMA_SQL
import re
def normalized_schema(sql):
    return re.sub(r'\s+',' ',re.sub(r'(?i)\bIF NOT EXISTS\s+','',sql)).strip().rstrip(';')
EXPECTED_SCHEMA={}
for statement in SCHEMA_SQL.split(';'):
    statement=statement.strip()
    if not statement:continue
    m=re.match(r'CREATE\s+(?:UNIQUE\s+)?(TABLE|INDEX)\s+IF NOT EXISTS\s+(\w+)',statement,re.I)
    if not m:raise RuntimeError('UNREVIEWED_SYNTHETIC_SCHEMA')
    EXPECTED_SCHEMA[(m.group(1).lower(),m.group(2))]=normalized_schema(statement)
def compatibility(path):
    path=Path(path)
    if not path.is_file():return {"state":"MISSING","application_version":None}
    if any(p.is_symlink() for p in [path,*path.parents]):raise AdmissionError("DB_SYMLINK")
    connection=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)
    try:
        version=connection.execute("PRAGMA user_version").fetchone()[0]
        counter=connection.execute("PRAGMA schema_version").fetchone()[0]
        actual={(r[0],r[1]):normalized_schema(r[2]) for r in connection.execute("SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'")}
        structure=actual==EXPECTED_SCHEMA
        state="LEGACY_UNVERSIONED" if version==0 else "COMPATIBLE_SYNTHETIC" if version==SYNTHETIC_SCHEMA_VERSION and structure else "UNKNOWN"
        return {"state":state,"application_version":version,"sqlite_schema_counter":counter,"production_compatibility":"NOT_ESTABLISHED"}
    finally:connection.close()
def initialize_synthetic(bound,name,*,current_run,approved=False):
    if approved is not True or bound.current_run!=Path(current_run):raise AdmissionError("SYNTHETIC_INITIALIZATION_NOT_APPROVED")
    if Path(current_run).parent.name!=".m02-synthetic":raise AdmissionError("INVALID_RUN_ROOT")
    path=bound.child(name)
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd);identity=(s.st_dev,s.st_ino)
    finally:os.close(fd)
    bound.check()
    s=path.stat()
    if identity!=(s.st_dev,s.st_ino):raise AdmissionError("DB_IDENTITY_CHANGED")
    c=sqlite3.connect(path)
    try:c.executescript(SCHEMA_SQL);c.execute("PRAGMA user_version=2002");c.commit()
    finally:c.close()
    return path
def open_compatible(path):
    if compatibility(path)["state"]!="COMPATIBLE_SYNTHETIC":raise AdmissionError("DB_COMPATIBILITY_BLOCKED")
    c=sqlite3.connect(Path(path).as_uri()+"?mode=rw",uri=True);c.row_factory=sqlite3.Row;c.execute("PRAGMA foreign_keys=ON")
    return c
def seed_members(connection,members,*,approved=False):
    if approved is not True:raise AdmissionError("SEED_NOT_APPROVED")
    fields=("open_id","canonical_name","display_name","account_type","studio_role","authority_role","active","notes")
    if any(type(m) is not dict or set(m)!=set(fields) or not str(m['open_id']).startswith(('synthetic-','synthetic_private_')) or type(m['active']) is not int or m['active'] not in (0,1) for m in members):raise AdmissionError("SYNTHETIC_SEED_INVALID")
    result=[]
    with connection:
        for m in members:
            row=connection.execute("SELECT "+','.join(fields)+" FROM members WHERE open_id=?",(m['open_id'],)).fetchone()
            if row is not None:
                result.append("NOOP" if tuple(row)==tuple(m[k] for k in fields) else "CONFLICT")
            else:
                connection.execute("INSERT INTO members ("+','.join(fields)+",created_at_unix,updated_at_unix) VALUES (?,?,?,?,?,?,?,?,0,0)",tuple(m[k] for k in fields));result.append("INSERTED")
    return result
