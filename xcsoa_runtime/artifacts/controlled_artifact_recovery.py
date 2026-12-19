"""Reopen the original controlled session in place, without resuming authority.

This module borrows the original Runtime/L1/Journal reopen, CORE-EXEC connection,
ConsumerLease and ControlledArtifactHost. It creates no store, approval, grant,
provider or event consumer. A fresh authenticated actor is not the old request.
Until C01 installs an exact recovery approval, old disclosure attempts HOLD.
"""
import json
import os
import stat
from dataclasses import asdict

from scripts.studio_sprint_online import ConsumerLease, local_path
from xcsoa_runtime.auth import Verdict, identifier
from xcsoa_runtime.business.teaching.p4_runtime_harness import build_runtime
from xcsoa_runtime.workspace.runtime_assembly import RuntimeScope
from xcsoa_runtime.artifacts.studio_artifact_host import ControlledArtifactHost
from xcsoa_runtime.workspace.storage import digest


def _existing(path, *, directory=False, private=True):
    path = local_path(path)
    info = path.stat()
    valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if (not valid or info.st_uid != os.getuid() or info.st_mode & (0o077 if private else 0o022)
            or not directory and info.st_nlink != 1):
        raise ValueError('PRIVATE_EXISTING_RECOVERY_PATH_REQUIRED')
    return path


def _identity(path):
    info = path.stat()
    return (str(path), info.st_dev, info.st_ino)


def adopt_retired_consumer(host, replacement):
    """Delegate same-process lease turnover to C01's exact original host port.

    No source callback reinstall, new Runtime, DB, approval or token occurs.
    The original owner validates retirement, identity, current actor and HOLD.
    """
    if type(host) is not ControlledArtifactHost:
        raise ValueError('ORIGINAL_CONTROLLED_HOST_REQUIRED')
    return host.adopt_consumer_lease(replacement)


class ControlledArtifactRecovery:
    """One explicit reopen handle; no timer, automatic dispatch or retry loop.

    Call only after closing the previous runtime and reacquiring the original
    ConsumerLease. The execution connection is borrowed and never initialized.
    A new in-memory assembly represents the SAME absolute persistent runtime.
    Fresh ingress is authenticated but never submitted as a new Work or source.
    """
    def __init__(self, config, *, config_sha256, authority, adapter, fresh_envelope,
                 connection, lease, provider, transport=None, prepared_client=None,
                 feishu_control=False):
        fields = {'schema', 'mode', 'root', 'governance_db', 'binding', 'host'}
        if (type(config) is not dict or set(config) != fields
                or config.get('schema') != 'CONTROLLED_ARTIFACT_ISOLATED_SESSION_V1'
                or config.get('mode') != 'LOCAL_SYNTHETIC_ONLY'
                or digest(config) != config_sha256 or type(feishu_control) is not bool
                or config['binding'] != asdict(authority.binding)
                or type(lease) is not ConsumerLease):
            raise ValueError('PINNED_EXISTING_CONTROLLED_SESSION_REQUIRED')
        self.config = json.loads(json.dumps(config))
        # Authenticate current actor before touching protected Runtime/SQL state.
        if feishu_control:
            from xcsoa_runtime.auth import FeishuOwnerReplyAuthority
            if type(authority) is not FeishuOwnerReplyAuthority or authority.binding.provider != 'FEISHU':
                raise ValueError('ORIGINAL_TYPED_FEISHU_CONTROL_AUTHORITY_REQUIRED')
            # Never relabel an ordinary reactive context or silently fall back.
            ctx = authority.begin_artifact_control(fresh_envelope, adapter)
        else:
            if authority.binding.provider != 'SYNTHETIC':
                raise ValueError('EXPLICIT_TYPED_FEISHU_CONTROL_ENTRY_REQUIRED')
            ctx = authority.begin(fresh_envelope, adapter)
        for operation in ('READ', 'STATE_COMMAND'):
            decision = authority.authorize(ctx, operation, ctx.conversation_ref)
            if (not authority.valid_decision(decision, ctx, operation, ctx.conversation_ref)
                    or decision.decision is not Verdict.ALLOW):
                raise PermissionError('FRESH_RECOVERY_ACTOR_REQUIRED')
        if (digest(list(RuntimeScope.from_context(ctx).key)) != config['host']['scope_sha256']
                or ctx.member_id != ctx.principal_id
                or ctx.principal_id not in config['host']['approver_ids']
                or ctx.chat_type != 'p2p'):
            raise PermissionError('EXACT_ORIGINAL_RECOVERY_SCOPE_REQUIRED')
        self.root = _existing(config['root'], directory=True)
        self.runtime_root = _existing(self.root / 'runtime', directory=True, private=False)
        self.cache_root = _existing(self.root / 'derived-cache', directory=True)
        execution = _existing(self.root / 'execution.sqlite')
        database = connection.execute('PRAGMA database_list').fetchone()[2]
        if str(local_path(database)) != str(execution) or connection.in_transaction:
            raise ValueError('SAME_ORIGINAL_EXECUTION_CONNECTION_REQUIRED')
        if (lease.path != self.root / '.bot.lock' or not lease.owns_path()
                or lease.go_sha256 != digest(config['host'])
                or lease.scope_id != config['host']['scope_sha256']):
            raise PermissionError('ORIGINAL_REACQUIRED_CONSUMER_REQUIRED')
        # Exact original descriptor/Journal/store must exist. Never provision.
        for path in ('runtime_scope.json', 'journal/events.jsonl'):
            local_path(self.runtime_root / path)
            if not (self.runtime_root / path).is_file():
                raise ValueError('ORIGINAL_RUNTIME_EVIDENCE_REQUIRED')
        self.identity = dict(runtime=_identity(self.runtime_root), execution=_identity(execution),
                             cache=_identity(self.cache_root))
        self.connection = connection
        self.runtime = None
        self.host = None
        try:
            self.runtime, _ = build_runtime(self.runtime_root, authority=authority, adapter=adapter,
                initial_context=ctx, provider=provider, lessons=(), mode='chat_read', reopen=True)
            client = dict(transport=transport)
            if prepared_client is not None:
                client['prepared_client'] = prepared_client
            self.host = ControlledArtifactHost(self.runtime, connection, config=config['host'],
                config_sha256=digest(config['host']), lease=lease,
                cache_root=self.cache_root, **client)
            # Original restore attaches fresh context without altering saved
            # Work input, original request IDs, intent rows or approval binding.
            self.actor = ctx
            self.work_ids = tuple(self.runtime.controller.works)
        except BaseException:
            self.close()
            raise

    def _current(self):
        if self.host is None:
            raise ValueError('RECOVERY_HANDLE_CLOSED')
        for name, path in (('runtime', self.runtime_root), ('cache', self.cache_root),
                           ('execution', self.root / 'execution.sqlite')):
            if _identity(local_path(path)) != self.identity[name]:
                raise ValueError('ORIGINAL_RECOVERY_IDENTITY_CHANGED')
        return self.host.current(command=True)

    def inspect(self, outbox_id):
        if not identifier(outbox_id):
            raise ValueError('EXACT_ORIGINAL_OUTBOX_REQUIRED')
        ctx = self._current()
        row = self.host.outbox.inspect(ctx, outbox_id)
        if row is None:
            raise ValueError('ORIGINAL_NAMESPACE_OUTBOX_REQUIRED')
        step = self.host.outbox.attachment(ctx, outbox_id)
        response = self.host.outbox.recipient_status(ctx, outbox_id)
        intent = json.loads(row['intent_json'])
        if intent['operation'] != 'ATTACHMENT' or step is None:
            raise ValueError('ORIGINAL_ATTACHMENT_REQUIRED')
        # This is a projection of original facts, never a replacement ledger.
        return dict(schema='CONTROLLED_ARTIFACT_RECOVERY_VIEW_V1', outbox_id=outbox_id,
            action_run_id=row['action_run_id'], namespace=row['namespace'], state=row['state'],
            attempt=row['attempt'], fencing_token=row['fencing_token'], version=row['version'],
            original_request_id=intent['request_id'], current_actor_request_id=ctx.request_id,
            work_ids=list(self.work_ids), attachment=step, recipient=response,
            runtime_identity=self.identity['runtime'], execution_identity=self.identity['execution'],
            automatic_retry=False, recovery_authorization='NOT_GRANTED_BY_REOPEN')

    def expire_sending(self, outbox_id):
        """Never use the original namespace-wide expiry for a selected row.

        Even without LEASED rows, that old public port can mutate another
        SENDING row. C13's exact targeted port must be integrated separately.
        """
        return self.hold(outbox_id, 'TARGETED_LEASE_RECOVERY_OWNER_PORT_REQUIRED')

    def _expected(self, outbox_id, expected_version, expected_fencing_token):
        if (type(expected_version) is not int or expected_version < 1
                or type(expected_fencing_token) is not int or expected_fencing_token < 0):
            raise ValueError('EXACT_RECOVERY_VERSION_AND_FENCE_REQUIRED')
        view = self.inspect(outbox_id)
        if (view['version'] != expected_version
                or view['fencing_token'] != expected_fencing_token):
            raise ValueError('RECOVERY_CHECKPOINT_CHANGED')
        return view

    def prepare_delivery_recovery(self, outbox_id, *, action, expected_version,
                                  expected_fencing_token):
        """Ask the original host for a proposal, never approve or consume it."""
        if action not in ('RECONCILE_ONLY', 'CONTINUE_PROVEN_NOT_SENT'):
            raise ValueError('EXACT_RECOVERY_ACTION_REQUIRED')
        self._expected(outbox_id, expected_version, expected_fencing_token)
        method = getattr(type(self.host), 'prepare_delivery_recovery', None)
        if not callable(method):
            return self.hold(outbox_id, 'ORIGINAL_RECOVERY_APPROVAL_PORT_NOT_ASSEMBLED')
        return method(self.host, outbox_id, action=action, expected_version=expected_version,
                      expected_fencing_token=expected_fencing_token)

    def recover_delivery(self, outbox_id, *, approval_ref, expected_version,
                         expected_fencing_token):
        """Delegate the exact approved operation; never fall back to dispatch.

        Only C01's original caller can validate/consume the separately approved
        capability. C06 neither translates old request IDs nor grants a retry.
        """
        if not identifier(approval_ref):
            raise ValueError('EXACT_RECOVERY_APPROVAL_REQUIRED')
        self._expected(outbox_id, expected_version, expected_fencing_token)
        method = getattr(type(self.host), 'recover_delivery', None)
        if not callable(method):
            return self.hold(outbox_id, 'ORIGINAL_RECOVERY_EXECUTION_PORT_NOT_ASSEMBLED')
        return method(self.host, outbox_id, approval_ref=approval_ref, expected_version=expected_version,
                      expected_fencing_token=expected_fencing_token)

    def hold(self, outbox_id, reason):
        return dict(status='HOLD', reason=reason, view=self.inspect(outbox_id))

    def continue_delivery(self, outbox_id):
        """No grant/dispatch on reopen: original request differs from fresh actor.

        C01 must add a separately authenticated recovery approval bound to the
        old ActionRun/Intent/checkpoint and current actor before wiring resume.
        In particular the old one-shot token is never reconstructed here.
        """
        view = self.inspect(outbox_id)
        if view['state'] in ('SENT', 'SUPPRESSED', 'FAILED'):
            return dict(status='PRESERVED_TERMINAL', view=view)
        return dict(status='HOLD', reason='EXACT_NEW_RECOVERY_APPROVAL_OWNER_PORT_REQUIRED', view=view)

    def reconcile(self, outbox_id):
        # 790's original controlled host explicitly rejects RECONCILE. Do not
        # query a provider and then bypass that owner to apply its response.
        return self.hold(outbox_id, 'ORIGINAL_RECONCILE_AUTHORIZATION_NOT_ASSEMBLED')

    def close(self):
        if self.runtime is not None:
            self.runtime.close()
            self.runtime = None
        self.host = None
