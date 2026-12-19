"""SQLite is opened only on fresh VERIFY/WORK copies, never the sealed bundle."""
import copy
import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from .files import BackupError, Directory, identity
from .capture import scan_bundle


def isolated_copy(binding,bundle_path,role,name,*,synthetic_approval=False):
    if not synthetic_approval or role not in {"VERIFY","WORK"}:
        raise BackupError("ISOLATED_COPY_NOT_APPROVED")
    bundle_path=Path(bundle_path)
    if binding.paths["BUNDLE"] not in bundle_path.parents:
        raise BackupError("UNBOUND_BUNDLE")
    observed=scan_bundle(bundle_path)
    if observed["capture_state"]!="COMPLETE":raise BackupError("BUNDLE_NOT_COMPLETE")
    manifest=observed["manifest"]
    if manifest["binding_hash"]!=binding.fingerprint():raise BackupError("BUNDLE_BINDING_MISMATCH")
    entries=manifest["files"]
    db=[e for e in entries if e["role"]=="DB_MAIN"]
    wal=[e for e in entries if e["role"]=="DB_WAL"]
    if len(db)!=1 or len(wal)>1:raise BackupError("DB_FAMILY_INVALID")
    with Directory(binding.paths[role]) as parent:
        if parent.initial!=tuple(binding.identities[role]):raise BackupError("COPY_ROOT_IDENTITY_CHANGED")
        binding.check_root_protection(role,parent)
        with parent.mkdir_new(name) as fresh,Directory(bundle_path) as bundle:
            copied=[]
            for e,suffix in [(db[0],"")]+([(wal[0],"-wal")] if wal else []):
                record=bundle.copy("files/"+e["path"],fresh,"database.sqlite"+suffix)
                if record["sha256"]!=e["sha256"]:raise BackupError("COPY_CHECKSUM_MISMATCH")
                if identity(bundle.stat("files/"+e["path"]))==identity(fresh.stat("database.sqlite"+suffix)):
                    raise BackupError("WRITABLE_COPY_ALIAS")
                copied.append(record)
            fresh.sync();parent.sync()
            result={"path":str(fresh.path),"db_path":str(fresh.path/"database.sqlite"),
                    "role":role,"shm_reused":False,"copied":copied,"manifest_hash":observed["manifest_hash"],
                    "directory_identity":list(fresh.initial),"database_identity":list(identity(fresh.stat("database.sqlite")))}
    return result


def inspect_copy(copy_info,*,expected_schema="synthetic-items-v1",budget_seconds=30,now=time.monotonic):
    path=Path(copy_info["db_path"])
    permitted=Path(__file__).resolve().parents[1]/".m01-synthetic"
    if (copy_info["role"] not in {"VERIFY","WORK"} or "BUNDLE" in path.parts
        or permitted not in path.parents or path.parent.parent.name!=copy_info["role"]
        or path.parent!=Path(copy_info["path"]) or path.name!="database.sqlite"):
        raise BackupError("SQLITE_COPY_ROLE_INVALID")
    # Descriptor-open/fstat immediately before native SQLite path use. The
    # synthetic policy also rejects resolved escapes. This is not a native race sandbox.
    with Directory(path.parent) as root:
        if list(root.initial)!=copy_info.get("directory_identity"):
            raise BackupError("COPY_DIRECTORY_IDENTITY_CHANGED")
        with root.opened("database.sqlite") as fd:
            if list(identity(os.fstat(fd)))!=copy_info.get("database_identity"):
                raise BackupError("COPY_DATABASE_IDENTITY_CHANGED")
    deadline=now()+budget_seconds
    def check_time():
        if now()>=deadline:raise BackupError("VERIFY_TIMEOUT")
    result={"db_consistency":"NOT_RUN","db_structure":"NOT_RUN","synthetic_restore_smoke":"NOT_RUN",
            "isolated_restore_compatibility":"NOT_RUN","application_regression":"NOT_RUN",
            "external_reconciliation":"NOT_RUN","independence":"SAME_DEVICE"}
    connection=None
    try:
        check_time()
        connection=sqlite3.connect(path.as_uri()+"?mode=rw",uri=True,timeout=.25)
        connection.execute("PRAGMA temp_store=MEMORY")
        connection.execute("PRAGMA query_only=ON")
        if hasattr(connection,"enable_load_extension"):
            connection.enable_load_extension(False)
        # Some system builds omit extension loading entirely; authorizer also denies SQL load_extension.
        denied={sqlite3.SQLITE_ATTACH,sqlite3.SQLITE_DETACH,sqlite3.SQLITE_INSERT,sqlite3.SQLITE_UPDATE,
                sqlite3.SQLITE_DELETE,sqlite3.SQLITE_CREATE_TABLE,sqlite3.SQLITE_DROP_TABLE,
                sqlite3.SQLITE_ALTER_TABLE,sqlite3.SQLITE_CREATE_INDEX,sqlite3.SQLITE_DROP_INDEX}
        def authorizer(action,a,b,*_):
            if action in denied or (action==sqlite3.SQLITE_FUNCTION and b=="load_extension"):
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK
        connection.set_authorizer(authorizer)
        connection.set_progress_handler(lambda:1 if now()>=deadline else 0,100)
        integrity=connection.execute("PRAGMA integrity_check").fetchall()
        fk=connection.execute("PRAGMA foreign_key_check").fetchmany(1)
        check_time()
        result["db_consistency"]="PASS" if integrity==[("ok",)] and not fk else "FAIL"
        names=connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
        version=connection.execute("PRAGMA user_version").fetchone()[0]
        result["user_version"]=version;result["table_count"]=len(names)
        if names==[("items",)] and expected_schema=="synthetic-items-v1":
            cols=[(x[1],x[2],x[3],x[5]) for x in connection.execute("PRAGMA table_info(items)")]
            indexes=connection.execute("PRAGMA index_list(items)").fetchall()
            foreign_keys=connection.execute("PRAGMA foreign_key_list(items)").fetchall()
            known=(cols==[("id","INTEGER",0,1),("value","TEXT",1,0)] and version==1)
            result["db_structure"]="PASS" if known else "UNKNOWN"
            result["index_count"]=len(indexes);result["foreign_key_definition_count"]=len(foreign_keys)
            result["bounded_row_count"]=connection.execute("SELECT count(*) FROM (SELECT 1 FROM items LIMIT 1001)").fetchone()[0]
            result["synthetic_restore_smoke"]="PASS" if known and result["db_consistency"]=="PASS" else "UNKNOWN"
        else:result["db_structure"]="UNKNOWN"
        check_time()
    except (sqlite3.Error,BackupError):
        result["db_structure"]="UNKNOWN"
        result["failure_code"]="VERIFY_TIMEOUT_OR_SQLITE_CHECK_FAILED"
        if result["db_consistency"]=="NOT_RUN":result["db_consistency"]="UNKNOWN"
    finally:
        if connection is not None:connection.close()
    return result


def verify(binding,bundle_path,name,*,synthetic_approval=False,expected_schema="synthetic-items-v1",budget_seconds=30,now=time.monotonic):
    before=scan_bundle(bundle_path)
    info=isolated_copy(binding,bundle_path,"VERIFY",name,synthetic_approval=synthetic_approval)
    checks=inspect_copy(info,expected_schema=expected_schema,budget_seconds=budget_seconds,now=now)
    after=scan_bundle(bundle_path)
    if before!=after:raise BackupError("ORIGINAL_BUNDLE_CHANGED")
    return {"copy":info,"checks":checks,"bundle_unchanged":True,"shm_reused":False}


def backup_status_with_checks(capture_status,checks):
    value=copy.deepcopy(capture_status)
    value["db_structure"]=("FAIL" if checks["db_consistency"]=="FAIL" else
                           checks["db_structure"] if checks["db_consistency"]=="PASS" else "UNKNOWN")
    # A synthetic SQL smoke is not production application/restore compatibility.
    value["isolated_restore"]="NOT_RUN"
    value["application_regression"]="NOT_RUN"
    value["external_reconciliation"]="NOT_RUN"
    return value


def assert_pre_migration(backup_status,*,secret_recovery_verified=False):
    fields=("file_checksum","db_structure","isolated_restore","application_regression","external_reconciliation")
    if (backup_status["capture_state"]!="COMPLETE" or backup_status["independence"]!="VERIFIED"
        or not secret_recovery_verified or any(backup_status[x]!="PASS" for x in fields)):
        raise BackupError("PRE_MIGRATION_GATE_CLOSED")
    return True
