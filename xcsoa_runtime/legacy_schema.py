"""Single-owner Personal Solo minimal compatibility schema (zero multi-member enterprise tables)."""

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT NOT NULL UNIQUE,
    chat_id TEXT NOT NULL,
    sender_open_id TEXT NOT NULL,
    sender_name TEXT,
    sender_role TEXT NOT NULL,
    message_type TEXT NOT NULL,
    content TEXT NOT NULL,
    feishu_create_timestamp INTEGER NOT NULL,
    created_at_unix INTEGER NOT NULL,
    received_at_unix INTEGER NOT NULL,
    mentioned_bot INTEGER NOT NULL CHECK (mentioned_bot IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_messages_chat_created
    ON messages(chat_id, created_at_unix DESC);

CREATE TABLE IF NOT EXISTS member_states (
    member_id TEXT PRIMARY KEY,
    display_name TEXT,
    current_focus TEXT,
    current_capabilities TEXT NOT NULL DEFAULT '[]',
    current_blockers TEXT NOT NULL DEFAULT '[]',
    learning_stage TEXT,
    active_projects TEXT NOT NULL DEFAULT '[]',
    source_refs TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'INACTIVE')),
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS project_states (
    project_id TEXT PRIMARY KEY,
    project_name TEXT,
    current_goal TEXT,
    phase TEXT,
    current_milestone TEXT,
    blockers TEXT NOT NULL DEFAULT '[]',
    owners TEXT NOT NULL DEFAULT '[]',
    constraints TEXT NOT NULL DEFAULT '[]',
    next_actions TEXT NOT NULL DEFAULT '[]',
    source_refs TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'INACTIVE')),
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS state_change_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_type TEXT NOT NULL CHECK (entity_type IN ('member', 'project')),
    entity_id TEXT NOT NULL,
    changed_fields TEXT NOT NULL,
    before_values TEXT NOT NULL,
    after_values TEXT NOT NULL,
    source_refs TEXT NOT NULL,
    reason TEXT,
    changed_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_state_mutations (
    pending_id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    entity_type TEXT NOT NULL CHECK (entity_type IN ('member', 'project')),
    entity_id TEXT NOT NULL,
    patch_json TEXT NOT NULL,
    source_refs_json TEXT NOT NULL,
    reason TEXT,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'CONFIRMED', 'APPLIED', 'CANCELLED', 'EXPIRED')),
    created_at_unix INTEGER NOT NULL,
    expires_at_unix INTEGER NOT NULL,
    confirmed_at_unix INTEGER,
    applied_at_unix INTEGER,
    cancelled_at_unix INTEGER
);

CREATE TABLE IF NOT EXISTS skill_method_records (
    record_id TEXT PRIMARY KEY CHECK (length(record_id) = 32),
    record_type TEXT NOT NULL CHECK (record_type IN ('SKILL', 'METHOD')),
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    description TEXT,
    scope_definition TEXT NOT NULL CHECK (length(trim(scope_definition)) > 0),
    usage_scope TEXT NOT NULL CHECK (usage_scope IN ('PERSONAL')),
    owner_type TEXT NOT NULL CHECK (owner_type IN ('MEMBER')),
    owner_id TEXT NOT NULL CHECK (length(trim(owner_id)) > 0),
    status TEXT NOT NULL CHECK (status IN ('DRAFT', 'ACTIVE', 'REVIEW_REQUIRED', 'SUSPENDED', 'SUPERSEDED', 'ARCHIVED')),
    evidence_refs_json TEXT NOT NULL,
    created_by TEXT NOT NULL CHECK (length(trim(created_by)) > 0),
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL,
    source_record_id TEXT,
    supersedes_id TEXT,
    approved_by TEXT,
    approved_at_unix INTEGER,
    review_due_at_unix INTEGER
);

CREATE TABLE IF NOT EXISTS skill_method_relations (
    source_record_id TEXT NOT NULL,
    relation_type TEXT NOT NULL CHECK (relation_type IN ('USES_METHOD', 'REQUIRES_SKILL')),
    target_record_id TEXT NOT NULL,
    created_by TEXT NOT NULL CHECK (length(trim(created_by)) > 0),
    created_at_unix INTEGER NOT NULL,
    evidence_refs_json TEXT NOT NULL,
    PRIMARY KEY (source_record_id, relation_type, target_record_id),
    CHECK (source_record_id != target_record_id)
);
"""
