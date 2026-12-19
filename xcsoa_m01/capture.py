"""M1 capture for explicitly bound SYNTHETIC runs only; no live execution path."""
import copy
import errno
import hashlib
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock
import json
import os
import re
import stat
from pathlib import Path
from .files import BackupError, Directory, canonical, digest, identity, parts, regular, stamp
from .policy import fd_path, mark_sealed

ROLES=("SOURCE","BUNDLE","VERIFY","WORK","TMP","LOGS")
CUTPOINTS=("attempt_created","family_checked","copy_chunk","file_fsynced",
           "readback_checked","all_files_captured","source_stability_checked",
           "manifest_fsynced","directories_fsynced","before_complete")


def script_hashes():
    root=Path(__file__).parent
    return [{"path":"xcsoa_m01/"+p.name,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in sorted(root.glob("*.py"))]


def secret_route(*, protected_target_binding, explicit_secret_protection, separate_live_approval):
    # Eligibility seam only. No encryption/key storage/live capture implemented.
    return ("PROTECTED_ADAPTER_ELIGIBLE_ONLY" if all(x is True for x in (protected_target_binding,
            explicit_secret_protection,separate_live_approval))
            else "REJECT_OR_SEPARATE_SECRET_CLASS")


def validate_branches(branches):
    if set(branches)!={"success_release","success_resume","failure","resume_preconditions"}:
        raise BackupError("MISSING_RELEASE_RESUME_BRANCH")
    for name in ("success_release","success_resume","resume_preconditions"):
        if type(branches[name]) is not bool:
            raise BackupError("ACTION_CONTROL_REQUIRES_EXACT_BOOLEAN")
    if branches["failure"] not in ("RELEASE_KEEP_OFF","HOLD_FOR_OPERATOR"):
        raise BackupError("INVALID_FAILURE_BRANCH")
    if branches["success_resume"] is True and branches["resume_preconditions"] is not True:
        raise BackupError("RESUME_PRECONDITIONS_MISSING")


class FakeClock:
    def __init__(self): self.t=0
    def now(self): return self.t
    def advance(self,seconds): self.t+=seconds
    def utc_ms(self): return 2000000000000+int(self.t*1000)


class FakeWriterControl:
    """Test-only operator contract, not a service supervisor or live permit."""
    def __init__(self,clock,initial="OFF",drain=0):
        self.clock=clock;self.initial=initial;self.state=initial;self.drain=drain
        self.held=False;self.valid=True;self.unknown_writer=False;self.events=[]
    def enter(self,drain_limit):
        if self.initial not in ("ON","OFF") or self.unknown_writer or not self.valid:
            raise BackupError("WRITER_CONTROL_NOT_ESTABLISHED")
        self.held=True;self.events.append("CONTROL_ENTER")
        self.events.append("STOP_NA" if self.initial=="OFF" else "FAKE_STOP")
        self.state="OFF";self.clock.advance(self.drain)
        if self.drain>drain_limit: raise BackupError("DRAIN_TIMEOUT")
        self.events.append("QUIESCENT")
    def check(self):
        if not self.held or not self.valid or self.unknown_writer:
            raise BackupError("WRITER_CONTROL_LOST")
    def finish(self,normal_completion,branches):
        validate_branches(branches)
        if type(normal_completion) is not bool:raise BackupError("INVALID_CONTROL_FLOW_DECISION")
        release=(branches["success_release"] is True if normal_completion
                 else branches["failure"]=="RELEASE_KEEP_OFF")
        if release:self.held=False;self.events.append("CONTROL_RELEASE")
        else:self.events.append("OPERATOR_TAKEOVER_HOLD")
        if self.initial=="OFF":self.events.append("RESUME_NA")
        elif normal_completion and release and branches["success_resume"] is True and branches["resume_preconditions"] is True:
            self.state="ON";self.events.append("FAKE_RESUME_APPROVED")
        else:self.events.append("KEEP_OFF_OPERATOR_DECISION")
        return {"branch":"NORMAL" if normal_completion else "FAILURE",
                "released":release,"held":self.held,"service_state":self.state,
                "resume_outcome":self.events[-1]}



class Binding:
    """Run-local bound plan + synthetic approval; never a new canonical registry."""
    def __init__(self,case_root,plan,entries,approval,branches,clock,protection,budgets):
        self.case_root=Path(case_root);self.plan=copy.deepcopy(plan)
        self.entries=copy.deepcopy(entries);self.approval=copy.deepcopy(approval)
        self.branches=copy.deepcopy(branches);self.clock=clock
        self.protection=copy.deepcopy(protection);self.budgets=copy.deepcopy(budgets)
        self.paths={role:self.case_root/role for role in ROLES}
        self.identities={};self.root_protection={}
        # Bind observed owner/access conditions, not a universal numeric mode.
        # The existing synthetic protection=True policy requires private access;
        # real encryption/protection adapters remain outside this implementation.
        for role,path in self.paths.items():
            with Directory(path) as d:
                current=os.fstat(d.fd)
                self.identities[role]=identity(current)
                self.root_protection[role]={"owner":current.st_uid,"access_mode":stat.S_IMODE(current.st_mode)}
    def payload(self):
        return {"plan":self.plan,"entries":self.entries,"paths":{k:str(v) for k,v in self.paths.items()},
                "identities":self.identities,"root_protection":self.root_protection,"branches":self.branches,"protection":self.protection,
                "budgets":self.budgets,"mode":"SYNTHETIC_ONLY"}
    def fingerprint(self):return digest(self.payload())
    def check_root_protection(self,role,directory):
        if directory.path!=self.paths[role] or directory.path!=self.case_root/role:
            raise BackupError("ROOT_ALIAS_OR_REBINDING")
        directory.check()
        current=os.fstat(directory.fd);bound=self.root_protection[role]
        if identity(current)!=tuple(self.identities[role]):raise BackupError("ROOT_IDENTITY_OR_ALIAS")
        if (current.st_uid!=bound["owner"] or current.st_uid!=os.getuid()
            or stat.S_IMODE(current.st_mode)!=bound["access_mode"]
            or current.st_mode&0o077 or self.protection.get(role) is not True):
            raise BackupError("ROOT_PROTECTION_UNCONFIRMED")

    def preflight(self,mode="SYNTHETIC_ONLY",check_sources=True):
        if mode!="SYNTHETIC_ONLY":raise BackupError("LIVE_ENABLEMENT_BLOCKED")
        permitted=Path(__file__).resolve().parents[1]/".m01-synthetic"
        if permitted not in self.case_root.parents:raise BackupError("NOT_SYNTHETIC_ROOT")
        if set(self.paths)!=set(ROLES):raise BackupError("MISSING_ROOT_BINDING")
        if self.plan.get("method")!="M1_QUIESCENT_FILESET" or self.plan.get("state")!="APPROVED":
            raise BackupError("METHOD_OR_STATE_NOT_APPROVED")
        for name in ("plan_id","allowlist_ref","bundle_root_ref","verify_root_ref","work_root_ref",
                     "writer_control_contract_ref","release_gate_ref","resume_gate_ref","failure_branch_ref","approval_ref"):
            if not self.plan.get(name):raise BackupError("MISSING_PLAN_BINDING")
        if any(self.plan.get(k)!=v for k,v in {"bundle_root_ref":"BUNDLE","verify_root_ref":"VERIFY","work_root_ref":"WORK"}.items()):
            raise BackupError("UNRESOLVED_ROOT_REFERENCE")
        if self.plan.get("temp_roots")!=["TMP","LOGS"]:raise BackupError("MISSING_TEMP_LOG_BINDING")
        for n in ("version","capture_deadline_seconds","drain_seconds"):
            if type(self.plan.get(n)) is not int or self.plan[n]<0:raise BackupError("INVALID_PLAN_BUDGET")
        if self.plan["version"]<1 or not 0<self.plan["capture_deadline_seconds"]<=300 or self.plan["drain_seconds"]>self.plan["capture_deadline_seconds"]:
            raise BackupError("INVALID_PLAN_BUDGET")
        if self.plan["script_hashes"]!=script_hashes():raise BackupError("SCRIPT_VERSION_MISMATCH")
        validate_branches(self.branches)
        if not self.entries:raise BackupError("EMPTY_ALLOWLIST")
        a=self.approval
        if (a.get("decision")!="APPROVED" or a.get("action")!="synthetic.backup.capture"
            or a.get("approval_id")!=self.plan["approval_ref"] or a.get("payload_hash")!=self.fingerprint()
            or a.get("target_id")!=self.plan["plan_id"] or a.get("target_version")!=self.plan["version"]
            or not a.get("issued_at",1)<=self.clock.utc_ms()<a.get("expires_at",0)
            or a.get("scope_ref")!="synthetic-only" or a.get("requester_principal_id")==a.get("approver_principal_id")):
            raise BackupError("SYNTHETIC_APPROVAL_MISMATCH")
        seen=set()
        for role,path in self.paths.items():
            if path!=self.case_root/role:raise BackupError("ROOT_ALIAS_OR_REBINDING")
            with Directory(path) as d:
                if d.initial!=tuple(self.identities[role]) or d.initial in seen:
                    raise BackupError("ROOT_IDENTITY_OR_ALIAS")
                seen.add(d.initial)
                self.check_root_protection(role,d)
                if self.budgets.get(role,0)<=0:raise BackupError("ROOT_CAPACITY_UNBOUND")
                v=os.fstatvfs(d.fd)
                if v.f_bavail*v.f_frsize<self.budgets[role]:raise BackupError("TARGET_CAPACITY_INSUFFICIENT")
        if not check_sources:return self.fingerprint()
        destinations=set();inodes=set();total=0;db=[]
        with Directory(self.paths["SOURCE"]) as src:
            for e in self.entries:
                parts(e["source"]);parts(e["destination"])
                if e["destination"] in destinations:raise BackupError("DUPLICATE_DESTINATION")
                destinations.add(e["destination"])
                if e.get("role") not in {"FILE","DB_MAIN","DB_WAL","DB_SHM_AUXILIARY"}:raise BackupError("UNKNOWN_FILE_ROLE")
                if e.get("class")=="SECRET":raise BackupError("SEPARATE_PROTECTED_SECRET_ROUTE_REQUIRED")
                if e.get("class")!="SYNTHETIC_PUBLIC":raise BackupError("CLASSIFICATION_UNBOUND")
                if e["source"]==e["destination"] and self.paths["SOURCE"]==self.paths["BUNDLE"]:
                    raise BackupError("SOURCE_DESTINATION_ALIAS")
                s=src.stat(e["source"])
                if s is None:raise BackupError("SOURCE_MISSING")
                regular(s)
                if identity(s) in inodes:raise BackupError("DUPLICATE_SOURCE_INODE")
                inodes.add(identity(s));total+=s.st_size
                if e["role"]=="DB_MAIN":db.append(e)
        if len(db)!=1:raise BackupError("ONE_SYNTHETIC_DB_REQUIRED")
        if total>min(self.budgets.values()):raise BackupError("BOUND_CAPACITY_EXCEEDED")
        self.db=db[0];return self.fingerprint()


def family(src,binding):
    main=binding.db["source"];result={}
    expected={main:"DB_MAIN",main+"-wal":"DB_WAL",main+"-shm":"DB_SHM_AUXILIARY"}
    if src.stat(main+"-journal") is not None:raise BackupError("UNEXPECTED_ROLLBACK_JOURNAL")
    entries={e["source"]:e for e in binding.entries}
    for n,role in expected.items():
        s=src.stat(n)
        if s is not None:
            regular(s);result[n]=stamp(s)
            if n not in entries or entries[n]["role"]!=role:raise BackupError("INCOMPLETE_DB_FAMILY_ALLOWLIST")
    if main not in result or (main+"-shm" in result and main+"-wal" not in result):
        raise BackupError("UNEXPLAINED_DB_FAMILY")
    return result


def scan_bundle(path):
    """Observation only: no writes, sealing registration, attempts or control actions.

    None is a local observation result, never a new BackupStatus enum. Callers
    must withhold BackupStatus and prevent new effects while observation fails.
    """
    try:
        with Directory(path) as d:
            expected=d.stat("COMPLETE")
            if expected is None:return {"capture_state":"INCOMPLETE","observation":"ABSENT"}
            p=d.path/"COMPLETE"
            with fd_path(p):fd=os.open("COMPLETE",os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d.fd)
            try:
                before=os.fstat(fd)
                if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=2
                    or stamp(expected)!=stamp(before)
                    or identity(before)!=identity(os.stat(".seal.pending",dir_fd=d.fd,follow_symlinks=False))):
                    raise BackupError("MARKER_IDENTITY")
                marker=json.loads(os.read(fd,65536))
                if stamp(before)!=stamp(os.fstat(fd)):raise BackupError("MARKER_CHANGED")
            finally:os.close(fd)
            raw=d.read("manifest.json")
            if marker.get("manifest_hash")!=hashlib.sha256(raw).hexdigest() or marker.get("state")!="COMPLETE":
                raise BackupError("MANIFEST_CHECKSUM")
            manifest=json.loads(raw);attempt=json.loads(d.read("attempt.json"))
            for key in ("bundle_id","plan_id","operation_id","attempt_id","previous_attempt","binding_hash"):
                if manifest[key]!=attempt[key]:raise BackupError("ATTEMPT_IDENTITY_MISMATCH")
            if (attempt["attempt_id"]!=d.path.name or attempt["operation_id"]!=d.path.parent.name
                or attempt["bundle_id"]!=attempt["operation_id"]+"."+attempt["attempt_id"]):
                raise BackupError("ATTEMPT_IDENTITY_MISMATCH")
            for e in manifest["files"]:
                data=d.read("files/"+e["path"])
                if len(data)!=e["bytes"] or hashlib.sha256(data).hexdigest()!=e["sha256"]:
                    raise BackupError("SEALED_FILE_CHECKSUM")
            if stamp(d.stat("COMPLETE"))!=stamp(before):raise BackupError("MARKER_CHANGED")
            d.check()
            return {"capture_state":"COMPLETE","observation":"VERIFIED","manifest":manifest,"manifest_hash":marker["manifest_hash"]}
    except OSError:
        return {"capture_state":None,"observation":"UNAVAILABLE",
                "error":{"code":"TRANSIENT_UNAVAILABLE","retryable":False,"safe_message":"PUBLICATION_OBSERVATION_UNAVAILABLE; reconcile before any new attempt"}}
    except (ValueError,KeyError,TypeError):
        return {"capture_state":"INCOMPLETE","observation":"INVALID"}


def status(manifest,manifest_hash,complete,clock):
    return {"bundle_id":manifest["bundle_id"],"plan_id":manifest["plan_id"],
      "capture_state":"COMPLETE" if complete else "INCOMPLETE","independence":"SAME_DEVICE",
      "file_checksum":"PASS" if complete else "NOT_RUN","db_structure":"NOT_RUN",
      "isolated_restore":"NOT_RUN","application_regression":"NOT_RUN","external_reconciliation":"NOT_RUN",
      "source_interval":manifest.get("source_interval",{}),"protected_copy_refs":[],"created_at":manifest.get("created_at",clock.utc_ms()),
      **({"manifest_hash":manifest_hash} if complete else {})}


def capture(binding,operation_id,attempt_id,writer,*,previous_attempt=None,inject=lambda _:None,mode="SYNTHETIC_ONLY"):
    fingerprint=binding.preflight(mode,check_sources=False)
    for name in (operation_id,attempt_id):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}",name):raise BackupError("INVALID_OPERATION_ATTEMPT_ID")
    clock=binding.clock;root=binding.paths["BUNDLE"];op=root/operation_id
    # Run-local serialization only, not a production registry/backup database.
    with Directory(root) as parent:
        lockname=operation_id+".lock"
        with fd_path(root/lockname):lock=os.open(lockname,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600,dir_fd=parent.fd)
        try:
            regular(os.fstat(lock))
            if identity(os.fstat(lock))!=identity(parent.stat(lockname)):raise BackupError("LOCK_IDENTITY_CHANGED")
            try:acquire_file_lock(lock, non_blocking=True)
            except BlockingIOError:raise BackupError("OPERATION_BUSY")
            if parent.stat(operation_id) is None:parent.mkdir_new(operation_id).close()
            with Directory(op) as od:
                if od.stat("binding.json") is None:
                    od.write_new("binding.json",canonical({"binding_hash":fingerprint}))
                if json.loads(od.read("binding.json"))["binding_hash"]!=fingerprint:
                    raise BackupError("OPERATION_PAYLOAD_CONFLICT")
                existing=sorted(n for n in os.listdir(od.fd) if n!="binding.json");completed=[]
                for name in existing:
                    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}",name):raise BackupError("UNRECOGNIZED_ATTEMPT")
                    with Directory(op/name) as old:
                        try:record=json.loads(old.read("attempt.json"))
                        except OSError:raise BackupError("PUBLICATION_OBSERVATION_UNAVAILABLE")
                        except ValueError:raise BackupError("ATTEMPT_RECORD_INVALID")
                        if record["binding_hash"]!=fingerprint:raise BackupError("OPERATION_PAYLOAD_CONFLICT")
                    observed=scan_bundle(op/name)
                    if observed["capture_state"] is None:raise BackupError("PUBLICATION_OBSERVATION_UNAVAILABLE")
                    if observed["observation"]=="INVALID":raise BackupError("ATTEMPT_PUBLICATION_INTEGRITY_FAILED")
                    if observed["capture_state"]=="COMPLETE":
                        if observed["manifest"]["binding_hash"]!=fingerprint:raise BackupError("OPERATION_PAYLOAD_CONFLICT")
                        completed.append(observed)
                if len(completed)>1:raise BackupError("AMBIGUOUS_CANONICAL_SUCCESS")
                if completed:
                    got=completed[0]
                    mark_sealed(op/got["manifest"]["attempt_id"])
                    return {"status":status(got["manifest"],got["manifest_hash"],True,clock),
                            "reused":True,"manifest":got["manifest"],"service_events":[],
                            "publication_observation":got,"control_flow_outcome":"REUSED_OBSERVED_COMPLETE",
                            "writer_control_outcome":{"branch":"NOT_ENTERED","resume_outcome":"NO_ACTION"}}
                if attempt_id in existing:raise BackupError("INCOMPLETE_REQUIRES_NEW_ATTEMPT")
                if existing and previous_attempt not in existing:raise BackupError("PREVIOUS_ATTEMPT_LINEAGE_REQUIRED")
                if not existing and previous_attempt is not None:raise BackupError("UNKNOWN_PREVIOUS_ATTEMPT")
                binding.preflight(mode)
                bundle=od.mkdir_new(attempt_id)
                with bundle:
                    basic={"bundle_id":operation_id+"."+attempt_id,"plan_id":binding.plan["plan_id"],"operation_id":operation_id,"attempt_id":attempt_id,"previous_attempt":previous_attempt,"binding_hash":fingerprint}
                    bundle.write_new("attempt.json",canonical(basic))
                    started=clock.now();last=started;failure=None;manifest=dict(basic);durability=[]
                    control_flow="ERROR";normal_completion=False;branches=copy.deepcopy(binding.branches)
                    def check(point):
                        nonlocal last
                        inject(point)
                        now=clock.now()
                        if now<last:raise BackupError("CLOCK_REGRESSION")
                        last=now
                        if now-started>=binding.plan["capture_deadline_seconds"]:raise BackupError("CAPTURE_TIMEOUT")
                        writer.check();bundle.check();parent.check();od.check()
                    try:
                        try:
                            writer.enter(binding.plan["drain_seconds"])
                            check("attempt_created")
                            with Directory(binding.paths["SOURCE"]) as src:
                                if src.initial!=tuple(binding.identities["SOURCE"]):raise BackupError("SOURCE_ROOT_IDENTITY_CHANGED")
                                initial_family=family(src,binding)
                                initial={e["source"]:stamp(src.stat(e["source"])) for e in binding.entries}
                                check("family_checked");files=[]
                                for e in binding.entries:
                                    rec=src.copy(e["source"],bundle,"files/"+e["destination"],check)
                                    rec["path"]=e["destination"];rec["role"]=e["role"]
                                    rec["restore_truth"]=e["role"]!="DB_SHM_AUXILIARY"
                                    files.append(rec)
                                check("all_files_captured")
                                for e,record in zip(binding.entries,files):
                                    if stamp(src.stat(e["source"]))!=initial[e["source"]]:raise BackupError("SOURCE_CHANGED")
                                    if hashlib.sha256(src.read(e["source"])).hexdigest()!=record["sha256"]:raise BackupError("SOURCE_CHANGED")
                                if family(src,binding)!=initial_family:raise BackupError("SOURCE_FAMILY_CHANGED")
                                src.check();check("source_stability_checked")
                                manifest.update({"files":files,"created_at":clock.utc_ms(),"source_interval":{"start_monotonic":started,"end_monotonic":clock.now(),"clock":"SYNTHETIC"},"lifecycle":"SEALED","independence":"SAME_DEVICE","secret_values_included":False,"script_hashes":binding.plan["script_hashes"],"durability_steps":["captured_files_fsync","destination_readback_checksum","source_family_stability","manifest_fsync","supported_directory_fsync","complete_marker_published_last"],"seal_meaning":"closed capture; not WORM/cryptographic/OS tamper proof"})
                                raw=canonical(manifest);mh=hashlib.sha256(raw).hexdigest()
                                bundle.write_new("manifest.json",raw);check("manifest_fsynced")
                                bundle.write_new(".seal.pending",canonical({"state":"COMPLETE","manifest_hash":mh}))
                                durability=[bundle.sync(),od.sync(),parent.sync()]
                                check("directories_fsynced");check("before_complete")
                                if family(src,binding)!=initial_family:raise BackupError("SOURCE_FAMILY_CHANGED")
                                if any(stamp(src.stat(e["source"]))!=initial[e["source"]] for e in binding.entries):
                                    raise BackupError("SOURCE_CHANGED_BEFORE_SEAL")
                                src.check();writer.check()
                                # Atomic no-overwrite publication is the final bundle mutation.
                                # No directory fsync AFTER publication is claimed.
                                with fd_path(bundle.path/"COMPLETE"):
                                    os.link(".seal.pending","COMPLETE",src_dir_fd=bundle.fd,dst_dir_fd=bundle.fd,follow_symlinks=False)
                                mark_sealed(bundle.path)
                            control_flow="NORMAL"
                        except (BackupError,OSError,KeyboardInterrupt) as error:
                            control_flow="INTERRUPTED" if isinstance(error,KeyboardInterrupt) else "ERROR"
                            failure=(str(error) if isinstance(error,BackupError) else
                                     "INTERRUPTED" if isinstance(error,KeyboardInterrupt) else
                                     "ENOSPC" if isinstance(error,OSError) and error.errno==errno.ENOSPC else "IO_OR_CAPTURE_FAILURE")
                        observed=scan_bundle(bundle.path)
                        complete=observed["capture_state"]=="COMPLETE"
                        if complete:
                            if any(observed["manifest"][k]!=v for k,v in basic.items()):
                                raise BackupError("ATTEMPT_IDENTITY_MISMATCH")
                            manifest=observed["manifest"];mark_sealed(bundle.path)
                        if control_flow=="NORMAL" and not complete:
                            control_flow="OBSERVATION_FAILED"
                            failure="PUBLICATION_OBSERVATION_UNAVAILABLE" if observed["capture_state"] is None else "PUBLICATION_INTEGRITY_FAILED"
                        normal_completion=control_flow=="NORMAL" and complete
                    finally:
                        writer_outcome=writer.finish(normal_completion,branches)
                    receipt={"status":(None if observed["capture_state"] is None else
                              status(manifest,observed.get("manifest_hash"),complete,clock)),
                             "failure_code":failure,"publication_observation":observed,
                             "control_flow_outcome":control_flow,"writer_control_outcome":writer_outcome,
                             "reused":False,"manifest":manifest if complete else basic,"service_events":list(writer.events),
                             "directory_durability":durability,"hardware_power_loss_guarantee":False}
                    if observed["capture_state"] is None:receipt["error"]=observed["error"]
                    # Separate run-local receipt; never write back into a sealed bundle.
                    try:
                        with Directory(binding.paths["LOGS"]) as logs:
                            logs.write_new(operation_id+"."+attempt_id+".json",canonical(receipt))
                    except OSError:receipt["receipt_persistence"]="FAILED_BUNDLE_STATE_UNCHANGED"
                    return receipt
        finally:os.close(lock)
