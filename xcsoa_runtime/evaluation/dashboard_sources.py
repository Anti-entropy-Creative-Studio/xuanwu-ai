"""Live, read-only registered M03 and L1 projections for one local viewer."""
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import json
import sqlite3

from m03_registration.canonical_registry import exact_registered_member, resolve_registry_path
from scripts.studio_service_control import _od02_read, read_json
from studio_organization import StudioOrganizationStore
from xcsoa_runtime.evidence.l1.l1_chat_shards import ChatShardStore, ShardNamespace, _hash
from xcsoa_runtime.evidence.l1.raw_storage_contract import namespace_hash_for_identity
from xcsoa_runtime.evidence.l1.schema_bootstrap import SchemaPlan
from xcsoa_runtime.evidence.l1.storage_identity import readonly_db as open_owner_db


@contextmanager
def readonly_db(path):
    with open_owner_db(Path(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        yield db


class RegisteredViewer:
    """A trusted local operator binds one isolated principal to the HTTP session.

    No HTTP parameter may select an inventory, viewer, database or source path.
    A fresh instance and a fresh M03 read are used for each request.
    """

    def __init__(self, inventory_path, viewer_id):
        self.path = Path(inventory_path)
        self.inventory = read_json(self.path)
        self.viewer = viewer_id
        self.sources = self._authorized_sources()
        self._status = {}

    def _authorized_sources(self):
        inv = self.inventory
        registry = resolve_registry_path(inv['registry'])
        with readonly_db(registry) as db:
            db.execute('BEGIN')
            member = exact_registered_member(db, self.viewer, app=inv['app'], tenant=inv['tenant'])
            organization = StudioOrganizationStore(db)
            sources = []
            for pin in inv['sources']:
                source = _od02_read(pin)
                ns = source['namespace']
                chat = source['chat_id']
                if ns[2:] != [inv['tenant'], inv['app']] or self.viewer not in source['senders']:
                    continue
                cut = 0
                if source['kind'] == 'PRIVATE':
                    owner_binding = f"m03-r3-private:{member['binding_id']}:{member['internal_member_id']}"
                    if (self.viewer != source.get('private_owner') or source['scope_id'] != member['internal_member_id']
                            or source['binding_reference'] != owner_binding):
                        continue
                else:
                    grants = organization.list_authorized_chat_scopes(chat_id=chat, caller_member_id=self.viewer)
                    grant = next((g for g in grants if (g['binding_id'], g['scope_type'], g['scope_id'])
                                 == (ns[1], source['kind'], source['scope_id'])), None)
                    if not grant:
                        continue
                    # Earlier messages in a rebound group need an original historical sharing grant.
                    cut = grant['binding_created_at_unix'] * 1000
                plan = SchemaPlan(Path(inv['studio_root']), ShardNamespace(*ns), chat, source['source_ref'],
                                  source['binding_reference'], 'BOUND_BY_ORIGINAL_OWNER')
                if (plan.plan_hash, plan.group_id) != (source['schema_plan_sha256'], source['group_id']):
                    raise PermissionError('REGISTERED_SOURCE_CHANGED')
                path = plan.group_root/'shards'/namespace_hash_for_identity(*ns)/(_hash([*ns, chat])+'.sqlite')
                if path.is_file():
                    sources.append((source, path, cut))
            return sources

    def _records(self, source, path, cut, *, ref=None, before=None, limit=60, body=False):
        # Do not select private text even into memory before the source, account,
        # origin, live message state, historical lower bound and author match.
        senders = [self.viewer] if source['kind'] == 'PRIVATE' else source['senders']
        sql = """SELECT m.message_id, m.sender, m.event_time_ms, m.payload_hash,
                    d.origin_metadata_json, m.source_revision, d.content_sha256,
                    COALESCE(NULLIF((SELECT count(*) FROM message_versions v WHERE v.message_id=m.message_id
                        AND v.normalization_status='APPLIED'),0),
                        CASE WHEN m.representation='LEGACY_NORMALIZED_ONLY' THEN 1 END),
                    (SELECT version FROM shard_state) FROM messages m JOIN message_read_metadata d
                    ON m.message_id=d.message_id AND m.payload_hash=d.payload_hash
                    WHERE m.chat_id=? AND m.deleted=0 AND m.event_time_ms>=?
                      AND json_valid(d.origin_metadata_json)
                      AND json_extract(d.origin_metadata_json,'$.authenticated_payload_hash') IS NOT NULL
                      AND m.sender IN (""" + ','.join('?' for _ in senders) + ')'
        args = [source['chat_id'], cut, *senders]
        if ref is not None:
            sql += ' AND m.message_id=?'
            args.append(ref)
        if before:
            sql += ' AND (m.event_time_ms,m.message_id)<(?,?)'
            args.extend(before)
        sql += ' ORDER BY m.event_time_ms DESC,m.message_id DESC LIMIT ?'
        with readonly_db(path) as db:
            db.execute('BEGIN')
            for mid, author, ts, payload_hash, metadata, platform_version, checksum, revision, source_version in db.execute(sql, (*args, limit)):
                origin = json.loads(metadata or '{}')
                if not origin.get('authenticated_payload_hash'):
                    continue
                result = dict(message_ref=mid, member_id=author, chat_id=source['chat_id'],
                              source_kind=source['kind'], source_ref=source['source_ref'],
                              message_revision=revision, platform_revision=platform_version, source_version=source_version,
                              content_sha256=checksum, event_time_ms=ts,
                              utc_at=datetime.fromtimestamp(ts / 1000, timezone.utc).isoformat())
                if body:
                    if origin.get('raw_content_type') == 'text':
                        content = db.execute('SELECT content FROM messages WHERE message_id=?', (mid,)).fetchone()[0]
                        result['body'] = ChatShardStore._qualified_body(db, source['source_ref'], mid, author,
                                                                      content, payload_hash)
                    else:
                        result['body'] = 'NOT_APPLICABLE'
                yield result

    def messages(self, *, before=None, limit=60):
        rows = [r for source, path, cut in self.sources
                for r in self._records(source, path, cut, before=before, limit=limit)]
        return sorted(rows, key=lambda r:(r['event_time_ms'],r['message_ref']), reverse=True)[:limit]

    def message(self, ref, *, body=False):
        matches = [r for source, path, cut in self.sources
                   for r in self._records(source,path,cut,ref=ref,limit=1,body=body)]
        if len(matches) != 1:
            return None
        return matches[0]

    def source_status(self, ref):
        if ref not in self._status:
            self._status[ref] = 'ACTIVE' if self.message(ref) else 'UNKNOWN'
        return self._status[ref]

    def work_roots(self):
        """Map only this principal's Work identities with live L1/M03 witnesses."""
        if hasattr(self, '_work_roots'):
            return self._work_roots
        from xcsoa_runtime.workspace.data_layout import workspace_path
        workspace = workspace_path(self.inventory['studio_root'], self.inventory.get('storage_layout'))
        files = [workspace/'WorkRecords'/'work_records.sqlite',
                 *(workspace/'ScopedWorkRecords').glob('*/work_records.sqlite')]
        result = {}
        ambiguous = set()
        for f in files:
            if not f.is_file():
                continue
            with readonly_db(f) as db:
                records = db.execute('SELECT work_id, message_ref, identity_json FROM works WHERE member_id=?',
                                     (self.viewer,))
                for wid, mid, identity in records:
                    identity = json.loads(identity)
                    allowed = any((s['chat_id'], s['namespace'][1], s['namespace'][2]) ==
                                  (identity.get('chat_ref'),identity.get('binding_ref'),identity.get('tenant_ref'))
                                  for s, _, _ in self.sources)
                    if not allowed or self.source_status(mid) != 'ACTIVE':
                        continue
                    if wid in result:
                        ambiguous.add(wid)
                    result[wid] = f.parent
        self._work_roots = {wid:p for wid,p in result.items() if wid not in ambiguous}
        return self._work_roots

    def disposition(self, ref):
        if ref.startswith('work-') and ref in self.work_roots():
            return 'ACTIVE'
        return self.source_status(ref)
