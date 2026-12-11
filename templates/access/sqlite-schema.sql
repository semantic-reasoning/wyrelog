-- wyrelog SQLite Schema (Phase 1)
-- Role: Policy Authority (Single Source of Truth)
-- Storage: ACID, single-writer (Platform team), Ed25519-signed
-- Reference: internal-discussion/FACT-STORAGE-ARCHITECTURE.md

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- Table: wyrelog_config
-- Runtime policy settings owned by the policy authority.
-- deployment_mode defaults to production when absent.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS wyrelog_config (
    config_key   TEXT    PRIMARY KEY,
    config_value TEXT    NOT NULL CHECK (
        config_key != 'deployment_mode'
        OR config_value IN ('production', 'development', 'demo')
    ),
    updated_at   INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- Table: tenants
-- Registry of known tenant ownership domains. Sealed tenants remain known
-- but reject new login/auth/decision/mutation traffic until unsealed.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id                TEXT    PRIMARY KEY,
    sealed                   INTEGER NOT NULL DEFAULT 0
        CHECK (sealed IN (0, 1)),
    lifecycle_state          TEXT    NOT NULL DEFAULT 'legacy_unclassified'
        CHECK (lifecycle_state IN ('legacy_unclassified', 'active',
            'sealing', 'sealed', 'unsealing')),
    lifecycle_generation     INTEGER NOT NULL DEFAULT 0
        CHECK (typeof(lifecycle_generation) = 'integer' AND
            lifecycle_generation BETWEEN 0 AND 9223372036854775807),
    sealed_generation        INTEGER NOT NULL DEFAULT 0
        CHECK (typeof(sealed_generation) = 'integer' AND
            sealed_generation BETWEEN 0 AND 9223372036854775807),
    reconciliation_generation INTEGER NOT NULL DEFAULT 0
        CHECK (typeof(reconciliation_generation) = 'integer' AND
            reconciliation_generation BETWEEN 0 AND 9223372036854775807),
    created_at               INTEGER NOT NULL,
    updated_at               INTEGER NOT NULL,
    -- Every tenant has exactly one owner (#1338). Built-in tenants are owned
    -- by the reserved system owner 'wr.system'; any other tenant by a human
    -- subject. The store enforces this with tenant_owner_* triggers.
    owner_subject_id         TEXT    NOT NULL DEFAULT '',
    sealed_by_capacity       TEXT CHECK(sealed_by_capacity IN ('owner','system_admin'))
);

INSERT OR IGNORE INTO tenants (tenant_id, owner_subject_id, sealed,
    created_at, updated_at)
VALUES ('__wr_default', 'wr.system', 0, unixepoch(), unixepoch());

-- ---------------------------------------------------------------------------
-- Table: roles
-- Defines named roles assignable to users/services.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS roles (
    role_id     TEXT    PRIMARY KEY,
    role_name   TEXT    UNIQUE NOT NULL,
    description TEXT,
    created_at  INTEGER,            -- Unix epoch (seconds)
    modified_at INTEGER
);

-- ---------------------------------------------------------------------------
-- Table: permissions
-- Atomic capability units, classed by sensitivity.
-- class: 'basic' | 'sensitive' | 'critical'
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS permissions (
    perm_id    TEXT PRIMARY KEY,
    perm_name  TEXT UNIQUE NOT NULL,
    class      TEXT NOT NULL CHECK (class IN ('basic', 'sensitive', 'critical')),
    created_at INTEGER                 -- Unix epoch (seconds)
);

-- ---------------------------------------------------------------------------
-- Table: role_permissions
-- Many-to-many mapping between roles and permissions.
-- Written only by Platform team; read by replication layer.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id    TEXT    NOT NULL,
    perm_id    TEXT    NOT NULL,
    granted_at INTEGER,               -- Unix epoch (seconds)
    granted_by TEXT,                  -- Platform engineer identifier
    PRIMARY KEY (role_id, perm_id),
    FOREIGN KEY (role_id) REFERENCES roles (role_id),
    FOREIGN KEY (perm_id) REFERENCES permissions (perm_id)
);

CREATE INDEX IF NOT EXISTS idx_role_permissions_role_id
    ON role_permissions (role_id);

CREATE INDEX IF NOT EXISTS idx_role_permissions_perm_id
    ON role_permissions (perm_id);

-- ---------------------------------------------------------------------------
-- Table: role_inheritances
-- Mutable role graph edges flattened into role_permission/2 snapshots.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS role_inheritances (
    child_role_id  TEXT    NOT NULL,
    parent_role_id TEXT    NOT NULL,
    granted_at     INTEGER,               -- Unix epoch (seconds)
    granted_by     TEXT,                  -- Platform engineer identifier
    PRIMARY KEY (child_role_id, parent_role_id),
    FOREIGN KEY (child_role_id) REFERENCES roles (role_id),
    FOREIGN KEY (parent_role_id) REFERENCES roles (role_id)
);

CREATE INDEX IF NOT EXISTS idx_role_inheritances_child
    ON role_inheritances (child_role_id);

CREATE INDEX IF NOT EXISTS idx_role_inheritances_parent
    ON role_inheritances (parent_role_id);

-- ---------------------------------------------------------------------------
-- Table: role_memberships
-- Per-principal role grants mirrored into member_of/3 snapshots.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS role_memberships (
    subject_id TEXT NOT NULL,
    role_id    TEXT NOT NULL,
    scope      TEXT NOT NULL,
    granted_at INTEGER,               -- Unix epoch (seconds)
    granted_by TEXT,                  -- Platform engineer identifier
    PRIMARY KEY (subject_id, role_id, scope),
    FOREIGN KEY (role_id) REFERENCES roles (role_id)
);

CREATE INDEX IF NOT EXISTS idx_role_memberships_role_id
    ON role_memberships (role_id);

CREATE INDEX IF NOT EXISTS idx_role_memberships_subject_scope
    ON role_memberships (subject_id, scope);

-- ---------------------------------------------------------------------------
-- Table: role_membership_events
-- Role membership grant/revoke history.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS role_membership_events (
    event_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_id TEXT NOT NULL,
    role_id    TEXT NOT NULL,
    scope      TEXT NOT NULL,
    operation  TEXT NOT NULL CHECK (operation IN ('grant', 'revoke')),
    created_at INTEGER NOT NULL,       -- Unix epoch (seconds)
    FOREIGN KEY (role_id) REFERENCES roles (role_id)
);

CREATE INDEX IF NOT EXISTS idx_role_membership_events_subject
    ON role_membership_events (subject_id);

CREATE INDEX IF NOT EXISTS idx_role_membership_events_role
    ON role_membership_events (role_id);

-- ---------------------------------------------------------------------------
-- Table: direct_permissions
-- Per-principal direct grants mirrored into direct_permission/3.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS direct_permissions (
    subject_id TEXT NOT NULL,
    perm_id    TEXT NOT NULL,
    scope      TEXT NOT NULL,
    granted_at INTEGER,               -- Unix epoch (seconds)
    PRIMARY KEY (subject_id, perm_id, scope),
    FOREIGN KEY (perm_id) REFERENCES permissions (perm_id)
);

CREATE INDEX IF NOT EXISTS idx_direct_permissions_perm_id
    ON direct_permissions (perm_id);

CREATE INDEX IF NOT EXISTS idx_direct_permissions_subject_scope
    ON direct_permissions (subject_id, scope);

-- ---------------------------------------------------------------------------
-- Table: direct_permission_events
-- Append-only grant/revoke ledger for direct_permission/3 changes.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS direct_permission_events (
    event_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_id TEXT    NOT NULL,
    perm_id    TEXT    NOT NULL,
    scope      TEXT    NOT NULL,
    operation  TEXT    NOT NULL CHECK (operation IN ('grant', 'revoke')),
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_direct_permission_events_subject
    ON direct_permission_events (subject_id);

CREATE INDEX IF NOT EXISTS idx_direct_permission_events_perm
    ON direct_permission_events (perm_id);

-- ---------------------------------------------------------------------------
-- Table: permission_states
-- Durable permission lifecycle state mirrored into perm_state/4.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS permission_states (
    subject_id TEXT    NOT NULL,
    perm_id    TEXT    NOT NULL,
    scope      TEXT    NOT NULL,
    state      TEXT    NOT NULL,
    updated_at INTEGER,
    PRIMARY KEY (subject_id, perm_id, scope)
);

CREATE INDEX IF NOT EXISTS idx_permission_states_state
    ON permission_states (state);

CREATE INDEX IF NOT EXISTS idx_permission_states_perm
    ON permission_states (perm_id);

-- ---------------------------------------------------------------------------
-- Table: permission_state_events
-- Append-only permission-state FSM transition ledger. Current state is kept in
-- permission_states; this table preserves the event edge that produced it.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS permission_state_events (
    event_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_id TEXT    NOT NULL,
    perm_id    TEXT    NOT NULL,
    scope      TEXT    NOT NULL,
    event      TEXT    NOT NULL,
    from_state TEXT    NOT NULL,
    to_state   TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_permission_state_events_subject
    ON permission_state_events (subject_id);

CREATE INDEX IF NOT EXISTS idx_permission_state_events_perm
    ON permission_state_events (perm_id);

CREATE INDEX IF NOT EXISTS idx_permission_state_events_event
    ON permission_state_events (event);

-- ---------------------------------------------------------------------------
-- Table: principal_states
-- Durable principal authentication state mirrored into principal_state/2.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS principal_states (
    subject_id           TEXT    PRIMARY KEY,
    state                TEXT    NOT NULL,
    updated_at           INTEGER,
    -- Issue #331 commit 5: failed_attempt_count is the count of
    -- consecutive verify failures since the last successful MFA verify
    -- (or admin reset); locked_at is the unix-epoch seconds the row
    -- entered the LOCKED state (NULL when not locked).
    failed_attempt_count INTEGER NOT NULL DEFAULT 0,
    locked_at            INTEGER
);

CREATE INDEX IF NOT EXISTS idx_principal_states_state
    ON principal_states (state);

-- ---------------------------------------------------------------------------
-- Table: principal_events
-- Append-only principal FSM transition ledger. Current state is kept in
-- principal_states; this table preserves the event edge that produced it.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS principal_events (
    event_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_id TEXT    NOT NULL,
    event      TEXT    NOT NULL,
    from_state TEXT    NOT NULL,
    to_state   TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_principal_events_subject_id
    ON principal_events (subject_id);

CREATE INDEX IF NOT EXISTS idx_principal_events_event
    ON principal_events (event);

-- ---------------------------------------------------------------------------
-- Table: session_states
-- Durable session lifecycle state mirrored into session_state/2.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS session_states (
    session_id TEXT PRIMARY KEY,
    state      TEXT    NOT NULL,
    updated_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_session_states_state
    ON session_states (state);

-- ---------------------------------------------------------------------------
-- Table: session_events
-- Append-only session FSM transition ledger. Current state is kept in
-- session_states; this table preserves the event edge that produced it.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS session_events (
    event_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT    NOT NULL,
    event      TEXT    NOT NULL,
    from_state TEXT    NOT NULL,
    to_state   TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_session_events_session_id
    ON session_events (session_id);

CREATE INDEX IF NOT EXISTS idx_session_events_event
    ON session_events (event);

-- ---------------------------------------------------------------------------
-- Table: audit_events
-- Append-only audit sink mirrored from runtime audit emission.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_events (
    id            TEXT    PRIMARY KEY,
    created_at_us INTEGER NOT NULL,
    subject_id    TEXT,
    action        TEXT,
    resource_id   TEXT,
    deny_reason   TEXT,
    deny_origin   TEXT,
    request_id    TEXT,
    decision      INTEGER NOT NULL CHECK (decision IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_audit_events_created_at_us
    ON audit_events (created_at_us);

CREATE INDEX IF NOT EXISTS idx_audit_events_subject_id
    ON audit_events (subject_id);

CREATE INDEX IF NOT EXISTS idx_audit_events_action
    ON audit_events (action);

CREATE INDEX IF NOT EXISTS idx_audit_events_decision
    ON audit_events (decision);

CREATE INDEX IF NOT EXISTS idx_audit_events_deny_reason
    ON audit_events (deny_reason);

CREATE INDEX IF NOT EXISTS idx_audit_events_deny_origin
    ON audit_events (deny_origin);

CREATE INDEX IF NOT EXISTS idx_audit_events_request_id
    ON audit_events (request_id);

-- ---------------------------------------------------------------------------
-- Table: audit_intentions
-- Durable audit append lifecycle. SQLite is the source of truth; this ledger
-- lets boot/query reconciliation distinguish pending runtime projection work
-- from fully committed audit rows while reserving chain/anchor metadata hooks.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_intentions (
    audit_id        TEXT    PRIMARY KEY,
    created_at_us   INTEGER NOT NULL,
    subject_id      TEXT,
    action          TEXT,
    resource_id     TEXT,
    deny_reason     TEXT,
    deny_origin     TEXT,
    request_id      TEXT,
    decision        INTEGER NOT NULL CHECK (decision IN (0, 1)),
    state           TEXT    NOT NULL CHECK
        (state IN ('pending', 'committed', 'failed')),
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    attempt_count   INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    chain_prev      TEXT,
    chain_hash      TEXT,
    anchor_batch_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_intentions_state
    ON audit_intentions (state);

CREATE INDEX IF NOT EXISTS idx_audit_intentions_action
    ON audit_intentions (action);

CREATE INDEX IF NOT EXISTS idx_audit_intentions_updated
    ON audit_intentions (updated_at);

-- ---------------------------------------------------------------------------
-- Table: fact_graphs
-- Metadata-only authority for tenant-owned fact graphs. Fact tuples and
-- compound payloads are stored outside this policy database; this registry
-- keeps only identity, ownership, schema version, and canonical storage
-- locators derived by the host from the configured fact root.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fact_graphs (
    tenant_id      TEXT    NOT NULL,
    graph_id       TEXT    NOT NULL,
    storage_uri    TEXT    NOT NULL,
    storage_path   TEXT    NOT NULL,
    schema_version INTEGER NOT NULL CHECK (schema_version > 0),
    owner_scope    TEXT    NOT NULL CHECK (owner_scope = tenant_id),
    sealed         INTEGER NOT NULL DEFAULT 0 CHECK (sealed IN (0, 1)),
    lifecycle_state TEXT   NOT NULL DEFAULT 'legacy_unclassified'
        CHECK (lifecycle_state IN ('legacy_unclassified', 'provisioning',
            'active', 'sealed', 'degraded')),
    store_uuid      TEXT,
    format_version  INTEGER CHECK (format_version IS NULL OR (
        typeof(format_version) = 'integer' AND
        format_version BETWEEN 1 AND 9223372036854775807)),
    path_encoding_version INTEGER CHECK (path_encoding_version IS NULL OR (
        typeof(path_encoding_version) = 'integer' AND
        path_encoding_version BETWEEN 1 AND 9223372036854775807)),
    lifecycle_generation INTEGER NOT NULL DEFAULT 0
        CHECK (typeof(lifecycle_generation) = 'integer' AND
            lifecycle_generation BETWEEN 0 AND 9223372036854775807),
    reconciliation_generation INTEGER NOT NULL DEFAULT 0
        CHECK (typeof(reconciliation_generation) = 'integer' AND
            reconciliation_generation BETWEEN 0 AND 9223372036854775807),
    last_error_class TEXT NOT NULL DEFAULT 'none'
        CHECK (last_error_class IN ('none', 'path', 'identity', 'format',
            'schema', 'open', 'replay', 'recovery', 'internal')),
    materialization_state TEXT NOT NULL DEFAULT 'unknown'
        CHECK (materialization_state IN ('unknown', 'never', 'pending',
            'materialized')),
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    sealed_at      INTEGER,
    PRIMARY KEY (tenant_id, graph_id),
    FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id)
);

CREATE INDEX IF NOT EXISTS idx_fact_graphs_tenant
    ON fact_graphs (tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_fact_graphs_store_uuid
    ON fact_graphs (store_uuid) WHERE store_uuid IS NOT NULL;

-- Durable tenant graph-count limits and fallback creates whose admission has
-- committed but whose safe filesystem materialization has not completed.
CREATE TABLE IF NOT EXISTS fact_tenant_quota_limits (
    tenant_id  TEXT NOT NULL,
    dimension  TEXT NOT NULL CHECK (dimension IN ('graph_count', 'write_rate',
        'logical_rows', 'concurrent_opens', 'schema_count')),
    hard_limit INTEGER CHECK (
        hard_limit IS NULL OR (typeof(hard_limit) = 'integer' AND hard_limit >= 0)),
    logical_byte_limit INTEGER CHECK (
        logical_byte_limit IS NULL OR
        (typeof(logical_byte_limit) = 'integer' AND logical_byte_limit >= 0)),
    rate_per_second INTEGER CHECK (
        rate_per_second IS NULL OR (typeof(rate_per_second) = 'integer' AND rate_per_second > 0)),
    burst INTEGER CHECK (
        burst IS NULL OR (typeof(burst) = 'integer' AND burst > 0)),
    updated_at INTEGER NOT NULL,
    CHECK ((dimension = 'graph_count' AND hard_limit IS NOT NULL
            AND logical_byte_limit IS NULL AND rate_per_second IS NULL
            AND burst IS NULL)
        OR (dimension = 'logical_rows' AND hard_limit IS NOT NULL
            AND logical_byte_limit IS NOT NULL AND rate_per_second IS NULL
            AND burst IS NULL)
        OR (dimension = 'write_rate' AND hard_limit IS NULL
            AND logical_byte_limit IS NULL AND rate_per_second IS NOT NULL
            AND burst IS NOT NULL)
        OR (dimension = 'concurrent_opens' AND hard_limit IS NOT NULL
            AND logical_byte_limit IS NULL AND rate_per_second IS NULL
            AND burst IS NULL)
        OR (dimension = 'schema_count' AND hard_limit IS NOT NULL
            AND logical_byte_limit IS NULL AND rate_per_second IS NULL
            AND burst IS NULL)),
    PRIMARY KEY (tenant_id, dimension),
    FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id)
);

CREATE TABLE IF NOT EXISTS fact_open_owners (
    owner_incarnation TEXT PRIMARY KEY,
    state TEXT NOT NULL CHECK (state IN ('active', 'retired')),
    registered_at INTEGER NOT NULL,
    retired_at INTEGER
);

CREATE TABLE IF NOT EXISTS fact_open_reservations (
    reservation_id TEXT PRIMARY KEY,
    owner_incarnation TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    graph_id TEXT NOT NULL,
    root_identity TEXT NOT NULL,
    token_identity TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'acquiring', 'active', 'cleanup_pending', 'settled')),
    recovery_claim TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (owner_incarnation) REFERENCES fact_open_owners (owner_incarnation),
    FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id)
);

CREATE INDEX IF NOT EXISTS idx_fact_open_reservations_tenant_state
    ON fact_open_reservations (tenant_id, state);

CREATE TABLE IF NOT EXISTS fact_open_settlements (
    reservation_id TEXT PRIMARY KEY,
    settlement_owner TEXT NOT NULL,
    recovery_claim TEXT,
    cleanup_succeeded INTEGER NOT NULL CHECK (cleanup_succeeded IN (0, 1)),
    settled_at INTEGER NOT NULL,
    FOREIGN KEY (reservation_id) REFERENCES fact_open_reservations (reservation_id)
);

CREATE TABLE IF NOT EXISTS fact_tenant_write_rate_state (
    tenant_id        TEXT PRIMARY KEY,
    tokens           INTEGER NOT NULL CHECK (tokens >= 0),
    refill_remainder INTEGER NOT NULL CHECK (
        refill_remainder BETWEEN 0 AND 999999),
    last_refill_at   INTEGER NOT NULL CHECK (last_refill_at >= 0),
    rate_per_second  INTEGER NOT NULL CHECK (rate_per_second > 0),
    burst            INTEGER NOT NULL CHECK (burst > 0),
    FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id)
);

-- Durable cumulative logical-row/byte usage. Reserved values are moved to
-- committed values by the policy-store operation journal's CAS settlement.
CREATE TABLE IF NOT EXISTS fact_tenant_logical_quota_usage (
    tenant_id       TEXT PRIMARY KEY,
    committed_rows  INTEGER NOT NULL CHECK (
        typeof(committed_rows) = 'integer' AND committed_rows >= 0),
    committed_bytes INTEGER NOT NULL CHECK (
        typeof(committed_bytes) = 'integer' AND committed_bytes >= 0),
    pending_rows    INTEGER NOT NULL CHECK (
        typeof(pending_rows) = 'integer' AND pending_rows >= 0),
    pending_bytes   INTEGER NOT NULL CHECK (
        typeof(pending_bytes) = 'integer' AND pending_bytes >= 0),
    FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id)
);

-- One row per cross-store mutation operation. request_id is the idempotency
-- identity; the remaining columns bind it to one tenant/graph/batch/payload.
CREATE TABLE IF NOT EXISTS fact_logical_quota_operations (
    request_id    TEXT NOT NULL,
    tenant_id     TEXT NOT NULL,
    graph_id      TEXT NOT NULL,
    batch_id      TEXT NOT NULL,
    payload_digest TEXT NOT NULL CHECK (
        typeof(payload_digest) = 'text' AND length(payload_digest) = 64 AND
        payload_digest = lower(payload_digest) AND
        payload_digest NOT GLOB '*[^0-9a-f]*'),
    requested_rows  INTEGER NOT NULL CHECK (
        typeof(requested_rows) = 'integer' AND requested_rows >= 0),
    requested_bytes INTEGER NOT NULL CHECK (
        typeof(requested_bytes) = 'integer' AND requested_bytes >= 0),
    applied_rows    INTEGER NOT NULL DEFAULT 0 CHECK (
        typeof(applied_rows) = 'integer' AND applied_rows >= 0),
    applied_bytes   INTEGER NOT NULL DEFAULT -1 CHECK (
        typeof(applied_bytes) = 'integer' AND applied_bytes >= -1),
    state TEXT NOT NULL CHECK (state IN ('pending', 'reconciling', 'settled',
        'cancelled')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, graph_id, request_id),
    UNIQUE (tenant_id, graph_id, batch_id, request_id, payload_digest),
    FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id)
);

CREATE INDEX IF NOT EXISTS idx_fact_logical_quota_operations_state
    ON fact_logical_quota_operations (tenant_id, state);

-- Durable conservative physical-byte reservations.  Inventory generation and
-- digest bind each reservation to one typed artifact observation; unstable or
-- over-limit observations remain charged in reconciling_bytes.
CREATE TABLE IF NOT EXISTS fact_tenant_physical_quota_limits (
    tenant_id       TEXT PRIMARY KEY,
    hard_limit      INTEGER NOT NULL CHECK (
        typeof(hard_limit) = 'integer' AND hard_limit >= 0),
    updated_at      INTEGER NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id)
);

CREATE TABLE IF NOT EXISTS fact_tenant_physical_quota_usage (
    tenant_id        TEXT PRIMARY KEY,
    committed_bytes  INTEGER NOT NULL CHECK (
        typeof(committed_bytes) = 'integer' AND committed_bytes >= 0),
    pending_bytes    INTEGER NOT NULL CHECK (
        typeof(pending_bytes) = 'integer' AND pending_bytes >= 0),
    reconciling_bytes INTEGER NOT NULL CHECK (
        typeof(reconciling_bytes) = 'integer' AND reconciling_bytes >= 0),
    FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id)
);

CREATE TABLE IF NOT EXISTS fact_physical_quota_reservations (
    request_id           TEXT NOT NULL,
    tenant_id            TEXT NOT NULL,
    graph_id             TEXT NOT NULL,
    inventory_generation TEXT NOT NULL,
    inventory_digest     TEXT NOT NULL CHECK (
        typeof(inventory_digest) = 'text' AND length(inventory_digest) = 64 AND
        inventory_digest = lower(inventory_digest) AND
        inventory_digest NOT GLOB '*[^0-9a-f]*'),
    requested_bytes      INTEGER NOT NULL CHECK (
        typeof(requested_bytes) = 'integer' AND requested_bytes >= 0),
    applied_bytes        INTEGER NOT NULL DEFAULT 0 CHECK (
        typeof(applied_bytes) = 'integer' AND applied_bytes >= 0),
    state                TEXT NOT NULL CHECK (state IN ('pending',
        'reconciling', 'settled', 'cancelled')),
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, graph_id, request_id),
    UNIQUE (tenant_id, graph_id, request_id, inventory_generation,
        inventory_digest),
    FOREIGN KEY (tenant_id, graph_id) REFERENCES fact_graphs (tenant_id, graph_id)
);

CREATE INDEX IF NOT EXISTS idx_fact_physical_quota_reservations_state
    ON fact_physical_quota_reservations (tenant_id, state);

-- The physical bytes charged to each graph: the highest stable observation
-- settled for it, so a settle charges only growth over it (#1509).  The
-- foreign key only keeps a charge row from outliving its graph; it does not
-- release committed_bytes, so a graph delete must subtract charged_bytes.
CREATE TABLE IF NOT EXISTS fact_physical_quota_graph_charges (
    tenant_id     TEXT NOT NULL,
    graph_id      TEXT NOT NULL,
    charged_bytes INTEGER NOT NULL CHECK (
        typeof(charged_bytes) = 'integer' AND charged_bytes >= 0),
    updated_at    INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, graph_id),
    FOREIGN KEY (tenant_id, graph_id) REFERENCES fact_graphs (tenant_id, graph_id)
);

CREATE TABLE IF NOT EXISTS fact_graph_create_reservations (
    tenant_id     TEXT NOT NULL,
    graph_id      TEXT NOT NULL,
    operation_uuid TEXT NOT NULL UNIQUE,
    request_digest TEXT NOT NULL CHECK (length(request_digest) = 64),
    fact_root     TEXT NOT NULL,
    storage_path  TEXT NOT NULL,
    storage_uri   TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, graph_id),
    FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id)
);

CREATE TRIGGER IF NOT EXISTS tenant_authority_insert_guard
BEFORE INSERT ON tenants BEGIN
    SELECT CASE WHEN NOT (
        typeof(NEW.lifecycle_generation) = 'integer' AND
        NEW.lifecycle_generation BETWEEN 0 AND 9223372036854775807 AND
        typeof(NEW.sealed_generation) = 'integer' AND
        NEW.sealed_generation BETWEEN 0 AND 9223372036854775807 AND
        typeof(NEW.reconciliation_generation) = 'integer' AND
        NEW.reconciliation_generation BETWEEN 0 AND 9223372036854775807)
    THEN RAISE(ABORT, 'invalid tenant generation domain') END;
    SELECT CASE WHEN NOT (
        NEW.lifecycle_state = 'legacy_unclassified' AND
        NEW.lifecycle_generation = 0 AND
        NEW.sealed_generation = 0 AND
        NEW.reconciliation_generation = 0)
    THEN RAISE(ABORT, 'invalid tenant authority') END;
END;

CREATE TRIGGER IF NOT EXISTS tenant_authority_update_guard
BEFORE UPDATE ON tenants BEGIN
    SELECT CASE WHEN NOT (
        typeof(NEW.lifecycle_generation) = 'integer' AND
        NEW.lifecycle_generation BETWEEN 0 AND 9223372036854775807 AND
        typeof(NEW.sealed_generation) = 'integer' AND
        NEW.sealed_generation BETWEEN 0 AND 9223372036854775807 AND
        typeof(NEW.reconciliation_generation) = 'integer' AND
        NEW.reconciliation_generation BETWEEN 0 AND 9223372036854775807)
    THEN RAISE(ABORT, 'invalid tenant generation domain') END;
    SELECT CASE WHEN NOT (
        NEW.lifecycle_state = 'legacy_unclassified' OR
        (NEW.lifecycle_state IN ('active', 'sealing') AND NEW.sealed = 0) OR
        (NEW.lifecycle_state IN ('sealed', 'unsealing') AND NEW.sealed = 1))
    THEN RAISE(ABORT, 'invalid tenant authority') END;
    SELECT CASE WHEN NOT (
        (NEW.sealed = OLD.sealed AND
            NEW.sealed_generation = OLD.sealed_generation) OR
        (NEW.sealed <> OLD.sealed AND
            OLD.sealed_generation < 9223372036854775807 AND
            NEW.sealed_generation = OLD.sealed_generation + 1))
    THEN RAISE(ABORT, 'invalid tenant sealed generation') END;
    SELECT CASE WHEN NEW.lifecycle_state = OLD.lifecycle_state AND
        NEW.lifecycle_generation != OLD.lifecycle_generation
    THEN RAISE(ABORT, 'invalid tenant lifecycle generation') END;
    SELECT CASE WHEN NEW.lifecycle_state != OLD.lifecycle_state AND (
        OLD.lifecycle_generation = 9223372036854775807 OR
        NEW.lifecycle_generation != OLD.lifecycle_generation + 1 OR NOT (
        (OLD.lifecycle_state = 'legacy_unclassified' AND
            NEW.lifecycle_state IN ('active', 'sealed')) OR
        (OLD.lifecycle_state = 'active' AND
            NEW.lifecycle_state = 'sealing') OR
        (OLD.lifecycle_state = 'sealing' AND
            NEW.lifecycle_state IN ('active', 'sealed')) OR
        (OLD.lifecycle_state = 'sealed' AND
            NEW.lifecycle_state = 'unsealing') OR
        (OLD.lifecycle_state = 'unsealing' AND
            NEW.lifecycle_state IN ('active', 'sealed'))))
    THEN RAISE(ABORT, 'illegal tenant lifecycle transition') END;
    SELECT CASE WHEN NEW.reconciliation_generation <
        OLD.reconciliation_generation OR NEW.reconciliation_generation >
        OLD.reconciliation_generation + 1
    THEN RAISE(ABORT, 'invalid tenant reconciliation generation') END;
    SELECT CASE WHEN OLD.lifecycle_state = 'legacy_unclassified' AND
        NEW.lifecycle_state IN ('active', 'sealed') AND
        NEW.reconciliation_generation != OLD.reconciliation_generation + 1
    THEN RAISE(ABORT, 'tenant promotion requires reconciliation') END;
    SELECT CASE WHEN NOT (OLD.lifecycle_state = 'legacy_unclassified' AND
        NEW.lifecycle_state IN ('active', 'sealed')) AND
        NEW.reconciliation_generation != OLD.reconciliation_generation
    THEN RAISE(ABORT, 'unexpected tenant reconciliation generation') END;
END;

CREATE TRIGGER IF NOT EXISTS fact_graph_authority_insert_guard
BEFORE INSERT ON fact_graphs BEGIN
    SELECT CASE WHEN NOT (
        typeof(NEW.lifecycle_generation) = 'integer' AND
        NEW.lifecycle_generation BETWEEN 0 AND 9223372036854775807 AND
        typeof(NEW.reconciliation_generation) = 'integer' AND
        NEW.reconciliation_generation BETWEEN 0 AND 9223372036854775807 AND
        (NEW.format_version IS NULL OR (
            typeof(NEW.format_version) = 'integer' AND
            NEW.format_version BETWEEN 1 AND 9223372036854775807)) AND
        (NEW.path_encoding_version IS NULL OR (
            typeof(NEW.path_encoding_version) = 'integer' AND
            NEW.path_encoding_version BETWEEN 1 AND 9223372036854775807)))
    THEN RAISE(ABORT, 'invalid graph integer domain') END;
    SELECT CASE WHEN NOT (
        (NEW.store_uuid IS NULL AND NEW.format_version IS NULL AND
            NEW.path_encoding_version IS NULL AND
            NEW.lifecycle_state = 'legacy_unclassified' AND
            NEW.lifecycle_generation = 0 AND
            NEW.reconciliation_generation = 0))
    THEN RAISE(ABORT, 'incomplete graph store identity') END;
    SELECT CASE WHEN NEW.store_uuid IS NOT NULL AND NOT (
        length(NEW.store_uuid) = 36 AND substr(NEW.store_uuid, 9, 1) = '-' AND
        substr(NEW.store_uuid, 14, 1) = '-' AND
        substr(NEW.store_uuid, 19, 1) = '-' AND
        substr(NEW.store_uuid, 24, 1) = '-' AND
        length(replace(NEW.store_uuid, '-', '')) = 32 AND
        NEW.store_uuid NOT GLOB '*[^0-9a-f-]*')
    THEN RAISE(ABORT, 'invalid graph store uuid') END;
    SELECT CASE WHEN NOT (
        (NEW.lifecycle_state = 'legacy_unclassified' AND
            NEW.last_error_class = 'none') OR
        (NEW.lifecycle_state = 'degraded' AND
            NEW.last_error_class != 'none') OR
        (NEW.lifecycle_state IN ('provisioning', 'active', 'sealed') AND
            NEW.last_error_class = 'none'))
    THEN RAISE(ABORT, 'invalid graph error class') END;
    SELECT CASE WHEN NOT (
        NEW.lifecycle_state = 'legacy_unclassified' OR
        (NEW.lifecycle_state = 'sealed' AND NEW.sealed = 1) OR
        (NEW.lifecycle_state IN ('provisioning', 'active', 'degraded') AND
            NEW.sealed = 0))
    THEN RAISE(ABORT, 'invalid graph sealed state') END;
END;

CREATE TRIGGER IF NOT EXISTS fact_graph_authority_update_guard
BEFORE UPDATE ON fact_graphs BEGIN
    SELECT CASE WHEN NOT (
        typeof(NEW.lifecycle_generation) = 'integer' AND
        NEW.lifecycle_generation BETWEEN 0 AND 9223372036854775807 AND
        typeof(NEW.reconciliation_generation) = 'integer' AND
        NEW.reconciliation_generation BETWEEN 0 AND 9223372036854775807 AND
        (NEW.format_version IS NULL OR (
            typeof(NEW.format_version) = 'integer' AND
            NEW.format_version BETWEEN 1 AND 9223372036854775807)) AND
        (NEW.path_encoding_version IS NULL OR (
            typeof(NEW.path_encoding_version) = 'integer' AND
            NEW.path_encoding_version BETWEEN 1 AND 9223372036854775807)))
    THEN RAISE(ABORT, 'invalid graph integer domain') END;
    SELECT CASE WHEN OLD.store_uuid IS NOT NULL AND
        OLD.store_uuid IS NOT NEW.store_uuid
    THEN RAISE(ABORT, 'immutable graph store uuid') END;
    SELECT CASE WHEN OLD.format_version IS NOT NULL AND
        OLD.format_version IS NOT NEW.format_version
    THEN RAISE(ABORT, 'immutable graph format version') END;
    SELECT CASE WHEN OLD.path_encoding_version IS NOT NULL AND
        OLD.path_encoding_version IS NOT NEW.path_encoding_version
    THEN RAISE(ABORT, 'immutable graph path encoding version') END;
    SELECT CASE WHEN OLD.lifecycle_state = 'legacy_unclassified' AND
        OLD.sealed = 1 AND NEW.sealed = 0
    THEN RAISE(ABORT, 'sealed legacy graph cannot be unsealed') END;
    SELECT CASE WHEN NOT (
        (NEW.store_uuid IS NULL AND NEW.format_version IS NULL AND
            NEW.path_encoding_version IS NULL AND
            NEW.lifecycle_state = 'legacy_unclassified') OR
        (NEW.store_uuid IS NOT NULL AND NEW.format_version IS NOT NULL AND
            NEW.path_encoding_version IS NOT NULL AND
            NEW.lifecycle_state != 'legacy_unclassified'))
    THEN RAISE(ABORT, 'incomplete graph store identity') END;
    SELECT CASE WHEN NEW.store_uuid IS NOT NULL AND NOT (
        length(NEW.store_uuid) = 36 AND substr(NEW.store_uuid, 9, 1) = '-' AND
        substr(NEW.store_uuid, 14, 1) = '-' AND
        substr(NEW.store_uuid, 19, 1) = '-' AND
        substr(NEW.store_uuid, 24, 1) = '-' AND
        length(replace(NEW.store_uuid, '-', '')) = 32 AND
        NEW.store_uuid NOT GLOB '*[^0-9a-f-]*')
    THEN RAISE(ABORT, 'invalid graph store uuid') END;
    SELECT CASE WHEN NEW.lifecycle_state = OLD.lifecycle_state AND
        NEW.lifecycle_generation != OLD.lifecycle_generation
    THEN RAISE(ABORT, 'invalid graph lifecycle generation') END;
    SELECT CASE WHEN NEW.lifecycle_state != OLD.lifecycle_state AND (
        OLD.lifecycle_generation = 9223372036854775807 OR
        NEW.lifecycle_generation != OLD.lifecycle_generation + 1 OR NOT (
        (OLD.lifecycle_state = 'legacy_unclassified' AND
            NEW.lifecycle_state = 'provisioning' AND OLD.sealed = 0) OR
        (OLD.lifecycle_state = 'provisioning' AND
            NEW.lifecycle_state IN ('active', 'degraded')) OR
        (OLD.lifecycle_state = 'active' AND
            NEW.lifecycle_state IN ('sealed', 'degraded')) OR
        (OLD.lifecycle_state = 'sealed' AND
            NEW.lifecycle_state IN ('active', 'degraded')) OR
        (OLD.lifecycle_state = 'degraded' AND
            NEW.lifecycle_state = 'active')))
    THEN RAISE(ABORT, 'illegal graph lifecycle transition') END;
    SELECT CASE WHEN NEW.reconciliation_generation <
        OLD.reconciliation_generation OR NEW.reconciliation_generation >
        OLD.reconciliation_generation + 1
    THEN RAISE(ABORT, 'invalid graph reconciliation generation') END;
    SELECT CASE WHEN OLD.lifecycle_state = 'degraded' AND
        NEW.lifecycle_state = 'active' AND
        NEW.reconciliation_generation != OLD.reconciliation_generation + 1
    THEN RAISE(ABORT, 'graph transition requires reconciliation') END;
    SELECT CASE WHEN NOT (OLD.lifecycle_state = 'degraded' AND
        NEW.lifecycle_state = 'active') AND
        NEW.reconciliation_generation != OLD.reconciliation_generation
    THEN RAISE(ABORT, 'unexpected graph reconciliation generation') END;
    SELECT CASE WHEN NEW.lifecycle_state = OLD.lifecycle_state AND
        NEW.last_error_class IS NOT OLD.last_error_class
    THEN RAISE(ABORT, 'graph error class requires transition') END;
    SELECT CASE WHEN NOT (
        (NEW.lifecycle_state = 'legacy_unclassified' AND
            NEW.last_error_class = 'none') OR
        (NEW.lifecycle_state = 'degraded' AND
            NEW.last_error_class != 'none') OR
        (NEW.lifecycle_state IN ('provisioning', 'active', 'sealed') AND
            NEW.last_error_class = 'none'))
    THEN RAISE(ABORT, 'invalid graph error class') END;
    SELECT CASE WHEN NOT (
        NEW.lifecycle_state = 'legacy_unclassified' OR
        (NEW.lifecycle_state = 'sealed' AND NEW.sealed = 1) OR
        (NEW.lifecycle_state IN ('provisioning', 'active', 'degraded') AND
            NEW.sealed = 0))
    THEN RAISE(ABORT, 'invalid graph sealed state') END;
END;

-- ---------------------------------------------------------------------------
-- Table: fact_graph_relations
-- Relation declarations available in a fact graph. No fact rows live here.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fact_graph_relations (
    tenant_id     TEXT    NOT NULL,
    graph_id      TEXT    NOT NULL,
    relation_name TEXT    NOT NULL,
    arity         INTEGER NOT NULL CHECK (arity > 0),
    PRIMARY KEY (tenant_id, graph_id, relation_name),
    FOREIGN KEY (tenant_id, graph_id)
        REFERENCES fact_graphs (tenant_id, graph_id)
        ON DELETE CASCADE
);

-- ---------------------------------------------------------------------------
-- Table: fact_graph_relation_columns
-- Ordered relation schema metadata. compound_ref identifies an external value
-- reference only; no compound payload is stored in policy SQLite.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fact_graph_relation_columns (
    tenant_id     TEXT    NOT NULL,
    graph_id      TEXT    NOT NULL,
    relation_name TEXT    NOT NULL,
    column_index  INTEGER NOT NULL CHECK (column_index >= 0),
    column_name   TEXT    NOT NULL,
    column_type   TEXT    NOT NULL CHECK
        (column_type IN ('symbol', 'int64', 'bool', 'compound_ref')),
    PRIMARY KEY (tenant_id, graph_id, relation_name, column_index),
    FOREIGN KEY (tenant_id, graph_id, relation_name)
        REFERENCES fact_graph_relations (tenant_id, graph_id, relation_name)
        ON DELETE CASCADE
);

-- ---------------------------------------------------------------------------
-- Table: fact_graph_query_allowlist
-- Named query metadata tied to existing permissions.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fact_graph_query_allowlist (
    tenant_id              TEXT    NOT NULL,
    graph_id               TEXT    NOT NULL,
    query_name             TEXT    NOT NULL,
    relation_name          TEXT    NOT NULL,
    required_permission_id TEXT    NOT NULL,
    max_rows               INTEGER NOT NULL CHECK (max_rows > 0),
    PRIMARY KEY (tenant_id, graph_id, query_name),
    FOREIGN KEY (tenant_id, graph_id, relation_name)
        REFERENCES fact_graph_relations (tenant_id, graph_id, relation_name),
    FOREIGN KEY (required_permission_id) REFERENCES permissions (perm_id)
);

-- ---------------------------------------------------------------------------
-- Table: fact_namespaces
-- Tenant/graph-scoped customer namespace registry. Reserved namespaces are
-- rejected by store-side validators. No fact rows live here.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fact_namespaces (
    tenant_id    TEXT    NOT NULL,
    graph_id     TEXT    NOT NULL,
    namespace_id TEXT    NOT NULL,
    visibility   INTEGER NOT NULL DEFAULT 1 CHECK (visibility IN (0, 1)),
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, graph_id, namespace_id),
    FOREIGN KEY (tenant_id, graph_id)
        REFERENCES fact_graphs (tenant_id, graph_id)
        ON DELETE CASCADE
);

-- ---------------------------------------------------------------------------
-- Table: fact_relation_schemas
-- Immutable relation schema metadata keyed by tenant, graph, namespace,
-- relation, and relation schema version.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fact_relation_schemas (
    tenant_id        TEXT    NOT NULL,
    graph_id         TEXT    NOT NULL,
    namespace_id     TEXT    NOT NULL,
    relation_name    TEXT    NOT NULL,
    schema_version   INTEGER NOT NULL CHECK (schema_version > 0),
    arity            INTEGER NOT NULL CHECK (arity > 0),
    relation_visible INTEGER NOT NULL DEFAULT 1 CHECK
        (relation_visible IN (0, 1)),
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, graph_id, namespace_id, relation_name,
        schema_version),
    FOREIGN KEY (tenant_id, graph_id, namespace_id)
        REFERENCES fact_namespaces (tenant_id, graph_id, namespace_id)
        ON DELETE CASCADE
);

-- ---------------------------------------------------------------------------
-- Table: fact_relation_schema_columns
-- Ordered typed column metadata for validating fact batches before append.
-- compound_ref names a durable logical marker; raw evaluator handles are not
-- stored in policy SQLite.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fact_relation_schema_columns (
    tenant_id      TEXT    NOT NULL,
    graph_id       TEXT    NOT NULL,
    namespace_id   TEXT    NOT NULL,
    relation_name  TEXT    NOT NULL,
    schema_version INTEGER NOT NULL CHECK (schema_version > 0),
    column_index   INTEGER NOT NULL CHECK (column_index >= 0),
    column_name    TEXT    NOT NULL,
    column_type    TEXT    NOT NULL CHECK
        (column_type IN ('symbol', 'string', 'int64', 'bool',
            'compound_ref')),
    nullable       INTEGER NOT NULL DEFAULT 0 CHECK (nullable IN (0, 1)),
    visible        INTEGER NOT NULL DEFAULT 1 CHECK (visible IN (0, 1)),
    PRIMARY KEY (tenant_id, graph_id, namespace_id, relation_name,
        schema_version, column_index),
    UNIQUE (tenant_id, graph_id, namespace_id, relation_name, schema_version,
        column_name),
    FOREIGN KEY (tenant_id, graph_id, namespace_id, relation_name,
        schema_version)
        REFERENCES fact_relation_schemas (tenant_id, graph_id, namespace_id,
            relation_name, schema_version)
        ON DELETE CASCADE
);

-- ---------------------------------------------------------------------------
-- Table: fact_relation_query_allowlist
-- Query metadata tied to an exact relation schema version.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fact_relation_query_allowlist (
    tenant_id              TEXT    NOT NULL,
    graph_id               TEXT    NOT NULL,
    namespace_id           TEXT    NOT NULL,
    relation_name          TEXT    NOT NULL,
    schema_version         INTEGER NOT NULL CHECK (schema_version > 0),
    query_name             TEXT    NOT NULL,
    required_permission_id TEXT    NOT NULL,
    max_rows               INTEGER NOT NULL CHECK (max_rows > 0),
    PRIMARY KEY (tenant_id, graph_id, query_name),
    FOREIGN KEY (tenant_id, graph_id, namespace_id, relation_name,
        schema_version)
        REFERENCES fact_relation_schemas (tenant_id, graph_id, namespace_id,
            relation_name, schema_version),
    FOREIGN KEY (required_permission_id) REFERENCES permissions (perm_id)
);

-- ---------------------------------------------------------------------------
-- Table: fact_rule_packs
-- One header per version of a graph's rule pack.  Versions are append-only;
-- pack_digest is SHA-256 over the rules in rule_index order.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fact_rule_packs (
    tenant_id    TEXT    NOT NULL,
    graph_id     TEXT    NOT NULL,
    pack_version INTEGER NOT NULL CHECK (typeof(pack_version) = 'integer'
        AND pack_version BETWEEN 1 AND 4294967295),
    rule_count   INTEGER NOT NULL CHECK (typeof(rule_count) = 'integer'
        AND rule_count BETWEEN 1 AND 256),
    pack_digest  BLOB    NOT NULL CHECK (typeof(pack_digest) = 'blob'
        AND length(pack_digest) = 32),
    created_at   INTEGER NOT NULL CHECK (typeof(created_at) = 'integer'
        AND created_at >= 0),
    PRIMARY KEY (tenant_id, graph_id, pack_version),
    FOREIGN KEY (tenant_id, graph_id)
        REFERENCES fact_graphs (tenant_id, graph_id)
        ON DELETE CASCADE
);

-- ---------------------------------------------------------------------------
-- Table: fact_rule_pack_rules
-- The source text of each rule of one pack version, keyed by the 1-based
-- rule_index the rule-pack compiler reports.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fact_rule_pack_rules (
    tenant_id    TEXT    NOT NULL,
    graph_id     TEXT    NOT NULL,
    pack_version INTEGER NOT NULL,
    rule_index   INTEGER NOT NULL CHECK (typeof(rule_index) = 'integer'
        AND rule_index BETWEEN 1 AND 256),
    rule_text    TEXT    NOT NULL CHECK (typeof(rule_text) = 'text'
        AND length(rule_text) > 0),
    PRIMARY KEY (tenant_id, graph_id, pack_version, rule_index),
    FOREIGN KEY (tenant_id, graph_id, pack_version)
        REFERENCES fact_rule_packs (tenant_id, graph_id, pack_version)
        ON DELETE CASCADE
);

CREATE TRIGGER IF NOT EXISTS fact_rule_packs_immutable
BEFORE UPDATE ON fact_rule_packs BEGIN
    SELECT RAISE(ABORT, 'immutable fact rule pack');
END;

CREATE TRIGGER IF NOT EXISTS fact_rule_pack_rules_immutable
BEFORE UPDATE ON fact_rule_pack_rules BEGIN
    SELECT RAISE(ABORT, 'immutable fact rule pack rule');
END;

-- ---------------------------------------------------------------------------
-- Inert service identity and credential authority (#353).
-- No row in these tables is seeded by the schema.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS service_principals (
    subject_id TEXT NOT NULL PRIMARY KEY CHECK (
        length(subject_id) BETWEEN 5 AND 128
        AND instr(subject_id, char(0)) = 0
        AND substr(subject_id, 1, 4) = 'svc:'
        AND substr(subject_id, 5, 1) GLOB '[A-Za-z0-9]'
        AND substr(subject_id, -1, 1) GLOB '[A-Za-z0-9]'
        AND subject_id NOT GLOB '*[^-A-Za-z0-9._:]*'
        AND subject_id NOT GLOB '*:[^A-Za-z0-9]*'
        AND subject_id NOT GLOB '*[^A-Za-z0-9]:*'
    ),
    display_name   TEXT    NOT NULL CHECK (length(display_name) BETWEEN 1 AND 256),
    state          TEXT    NOT NULL CHECK (state IN ('active', 'disabled')),
    generation     INTEGER NOT NULL DEFAULT 1 CHECK (generation >= 1),
    created_by     TEXT    NOT NULL CHECK (length(created_by) BETWEEN 1 AND 128),
    created_at_us  INTEGER NOT NULL CHECK (created_at_us > 0),
    updated_at_us  INTEGER NOT NULL CHECK (updated_at_us >= created_at_us),
    disabled_by    TEXT,
    disabled_at_us INTEGER,
    CHECK (disabled_by IS NULL OR length(disabled_by) BETWEEN 1 AND 128),
    CHECK (
        (state = 'active' AND disabled_by IS NULL AND disabled_at_us IS NULL)
        OR (state = 'disabled' AND disabled_by IS NOT NULL
            AND disabled_at_us IS NOT NULL
            AND disabled_at_us >= created_at_us)
    )
);

CREATE INDEX IF NOT EXISTS idx_service_principals_state_subject
    ON service_principals (state, subject_id);

CREATE TABLE IF NOT EXISTS service_credential_cvk (
    slot                    INTEGER PRIMARY KEY CHECK (slot = 1),
    generation              INTEGER NOT NULL UNIQUE CHECK (generation >= 1),
    envelope_format_version INTEGER NOT NULL CHECK (envelope_format_version >= 1),
    provider_binding        BLOB    NOT NULL CHECK (
        typeof(provider_binding) = 'blob' AND length(provider_binding) = 32),
    sealed_cvk              BLOB    NOT NULL CHECK (
        typeof(sealed_cvk) = 'blob' AND length(sealed_cvk) BETWEEN 1 AND 65536),
    created_at_us           INTEGER NOT NULL CHECK (created_at_us > 0),
    updated_at_us           INTEGER NOT NULL CHECK (updated_at_us >= created_at_us)
);

CREATE TABLE IF NOT EXISTS service_credential_handoff_escrows (
    escrow_id             TEXT NOT NULL PRIMARY KEY CHECK (
        typeof(escrow_id) = 'text' AND length(escrow_id) = 36
        AND instr(escrow_id, char(0)) = 0),
    operation             TEXT NOT NULL CHECK (operation IN ('issue', 'rotate')),
    request_id            TEXT NOT NULL UNIQUE CHECK (
        typeof(request_id) = 'text' AND length(request_id) BETWEEN 1 AND 256
        AND instr(request_id, char(0)) = 0),
    actor_subject_id      TEXT NOT NULL CHECK (
        typeof(actor_subject_id) = 'text' AND length(actor_subject_id) BETWEEN 1 AND 128
        AND instr(actor_subject_id, char(0)) = 0),
    target_digest         BLOB NOT NULL CHECK (typeof(target_digest) = 'blob' AND length(target_digest) = 32),
    credential_id         TEXT NOT NULL CHECK (
        typeof(credential_id) = 'text' AND length(credential_id) = 31
        AND substr(credential_id, 1, 4) = 'wlc_' AND instr(credential_id, char(0)) = 0),
    credential_generation INTEGER NOT NULL CHECK (credential_generation >= 1),
    deadline_at_us        INTEGER NOT NULL CHECK (deadline_at_us > 0),
    binding_digest        BLOB NOT NULL CHECK (typeof(binding_digest) = 'blob' AND length(binding_digest) = 32),
    sealed_envelope       BLOB NOT NULL CHECK (
        typeof(sealed_envelope) = 'blob' AND length(sealed_envelope) BETWEEN 1 AND 65536),
    created_at_us         INTEGER NOT NULL CHECK (created_at_us > 0)
);

CREATE INDEX IF NOT EXISTS idx_service_handoff_escrows_credential
    ON service_credential_handoff_escrows (credential_id, credential_generation);

CREATE TABLE IF NOT EXISTS service_credentials (
    credential_id             TEXT    NOT NULL PRIMARY KEY CHECK (
        length(credential_id) BETWEEN 1 AND 128
        AND instr(credential_id, char(0)) = 0),
    credential_format_version INTEGER NOT NULL CHECK (credential_format_version >= 1),
    subject_id                TEXT    NOT NULL,
    tenant_id                 TEXT    NOT NULL,
    generation                INTEGER NOT NULL DEFAULT 1 CHECK (generation >= 1),
    state                     TEXT    NOT NULL CHECK (state IN ('active', 'revoked')),
    verifier_version          INTEGER NOT NULL CHECK (verifier_version >= 1),
    salt                      BLOB    NOT NULL CHECK (
        typeof(salt) = 'blob' AND length(salt) = 16),
    verifier                  BLOB    NOT NULL CHECK (
        typeof(verifier) = 'blob' AND length(verifier) = 32),
    created_by                TEXT    NOT NULL CHECK (length(created_by) BETWEEN 1 AND 128),
    created_at_us             INTEGER NOT NULL CHECK (created_at_us > 0),
    updated_at_us             INTEGER NOT NULL CHECK (updated_at_us >= created_at_us),
    expires_at_us             INTEGER CHECK (expires_at_us IS NULL OR expires_at_us > created_at_us),
    last_used_at_us           INTEGER CHECK (last_used_at_us IS NULL OR last_used_at_us >= created_at_us),
    revoked_by                TEXT,
    revoked_at_us             INTEGER,
    rotated_from_id           TEXT,
    CHECK (revoked_by IS NULL OR length(revoked_by) BETWEEN 1 AND 128),
    UNIQUE (credential_id, subject_id, tenant_id),
    UNIQUE (rotated_from_id),
    FOREIGN KEY (subject_id) REFERENCES service_principals (subject_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (rotated_from_id, subject_id, tenant_id)
        REFERENCES service_credentials (credential_id, subject_id, tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (rotated_from_id IS NULL OR rotated_from_id <> credential_id),
    CHECK (
        (state = 'active' AND revoked_by IS NULL AND revoked_at_us IS NULL)
        OR (state = 'revoked' AND revoked_by IS NOT NULL
            AND revoked_at_us IS NOT NULL AND revoked_at_us >= created_at_us)
    )
);

CREATE INDEX IF NOT EXISTS idx_service_credentials_subject_tenant_state
    ON service_credentials (subject_id, tenant_id, state);
CREATE INDEX IF NOT EXISTS idx_service_credentials_tenant_state_expiry
    ON service_credentials (tenant_id, state, expires_at_us);

CREATE TABLE IF NOT EXISTS service_principal_events (
    event_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_id       TEXT    NOT NULL,
    event            TEXT    NOT NULL CHECK (event IN ('created', 'disabled')),
    from_state       TEXT    CHECK (from_state IS NULL OR from_state IN ('active', 'disabled')),
    to_state         TEXT    NOT NULL CHECK (to_state IN ('active', 'disabled')),
    generation       INTEGER NOT NULL CHECK (generation >= 1),
    actor_subject_id TEXT    NOT NULL CHECK (
        length(actor_subject_id) BETWEEN 1 AND 128),
    request_id       TEXT,
    created_at_us    INTEGER NOT NULL CHECK (created_at_us > 0),
    FOREIGN KEY (subject_id) REFERENCES service_principals (subject_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (
        (event = 'created' AND from_state IS NULL AND to_state = 'active')
        OR (event = 'disabled' AND from_state = 'active'
            AND to_state = 'disabled')
    )
);

CREATE INDEX IF NOT EXISTS idx_service_principal_events_subject_time
    ON service_principal_events (subject_id, created_at_us, event_id);
CREATE INDEX IF NOT EXISTS idx_service_principal_events_request
    ON service_principal_events (request_id);

CREATE TABLE IF NOT EXISTS service_credential_events (
    event_id              INTEGER PRIMARY KEY AUTOINCREMENT,
    credential_id         TEXT    NOT NULL,
    subject_id            TEXT    NOT NULL,
    tenant_id             TEXT    NOT NULL,
    event                 TEXT    NOT NULL CHECK (event IN ('issued', 'rotated', 'revoked')),
    from_state            TEXT    CHECK (from_state IS NULL OR from_state IN ('active', 'revoked')),
    to_state              TEXT    NOT NULL CHECK (to_state IN ('active', 'revoked')),
    generation            INTEGER NOT NULL CHECK (generation >= 1),
    actor_subject_id      TEXT    NOT NULL CHECK (
        length(actor_subject_id) BETWEEN 1 AND 128),
    request_id            TEXT,
    related_credential_id TEXT,
    created_at_us         INTEGER NOT NULL CHECK (created_at_us > 0),
    FOREIGN KEY (credential_id, subject_id, tenant_id)
        REFERENCES service_credentials (credential_id, subject_id, tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (related_credential_id, subject_id, tenant_id)
        REFERENCES service_credentials (credential_id, subject_id, tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (
        (event IN ('issued', 'rotated') AND from_state IS NULL
            AND to_state = 'active')
        OR (event = 'revoked' AND from_state = 'active'
            AND to_state = 'revoked')
    )
);

CREATE INDEX IF NOT EXISTS idx_service_credential_events_credential_time
    ON service_credential_events (credential_id, created_at_us, event_id);
CREATE INDEX IF NOT EXISTS idx_service_credential_events_owner_time
    ON service_credential_events (subject_id, tenant_id, created_at_us, event_id);
CREATE INDEX IF NOT EXISTS idx_service_credential_events_request
    ON service_credential_events (request_id);

CREATE TABLE IF NOT EXISTS service_domain_requests (
    request_id        TEXT NOT NULL PRIMARY KEY CHECK (
        length(request_id) BETWEEN 1 AND 256
        AND instr(request_id, char(0)) = 0),
    operation         TEXT NOT NULL CHECK (operation IN (
        'principal_create', 'principal_disable', 'credential_issue',
        'credential_revoke', 'credential_rotate')),
    resource_id       TEXT NOT NULL CHECK (
        length(resource_id) BETWEEN 1 AND 128
        AND instr(resource_id, char(0)) = 0),
    input_fingerprint BLOB NOT NULL CHECK (
        typeof(input_fingerprint) = 'blob'
        AND length(input_fingerprint) = 32),
    created_at_us     INTEGER NOT NULL CHECK (created_at_us > 0)
);

CREATE TABLE IF NOT EXISTS service_authority_writer_gate (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    lock_word INTEGER NOT NULL CHECK (lock_word = 0)
) WITHOUT ROWID;

INSERT OR IGNORE INTO service_authority_writer_gate (singleton, lock_word)
VALUES (1, 0);

CREATE TABLE IF NOT EXISTS service_exchange_audit_intentions (
    intention_id TEXT NOT NULL PRIMARY KEY CHECK (
        typeof(intention_id) = 'text' AND length(intention_id) = 36
        AND instr(intention_id, char(0)) = 0),
    payload_digest TEXT NOT NULL UNIQUE CHECK (
        typeof(payload_digest) = 'text' AND length(payload_digest) = 64
        AND payload_digest = lower(payload_digest)
        AND payload_digest NOT GLOB '*[^0-9a-f]*'),
    payload_schema_version INTEGER NOT NULL CHECK (
        typeof(payload_schema_version) = 'integer'
        AND payload_schema_version = 1),
    event_type TEXT NOT NULL CHECK (
        typeof(event_type) = 'text'
        AND event_type = 'service.credential.exchange'),
    outcome TEXT NOT NULL CHECK (typeof(outcome) = 'text'
        AND outcome = 'allowed'),
    created_at_us INTEGER NOT NULL CHECK (
        typeof(created_at_us) = 'integer' AND created_at_us > 0),
    request_id TEXT NOT NULL CHECK (
        typeof(request_id) = 'text' AND length(request_id) = 27
        AND instr(request_id, char(0)) = 0),
    credential_id TEXT NOT NULL CHECK (
        typeof(credential_id) = 'text' AND length(credential_id) = 31
        AND substr(credential_id, 1, 4) = 'wlc_'
        AND instr(credential_id, char(0)) = 0),
    credential_generation BLOB NOT NULL CHECK (
        typeof(credential_generation) = 'blob'
        AND length(credential_generation) = 8),
    service_principal TEXT NOT NULL CHECK (
        typeof(service_principal) = 'text'
    AND length(CAST(service_principal AS BLOB)) BETWEEN 5 AND 128
        AND instr(service_principal, char(0)) = 0),
    tenant_id TEXT NOT NULL CHECK (
        typeof(tenant_id) = 'text'
        AND length(CAST(tenant_id AS BLOB)) BETWEEN 1 AND 128
        AND instr(tenant_id, char(0)) = 0),
    fingerprint_schema_version INTEGER NOT NULL CHECK (
        typeof(fingerprint_schema_version) = 'integer'
        AND fingerprint_schema_version = 1),
    session_fingerprint TEXT NOT NULL CHECK (
        typeof(session_fingerprint) = 'text'
        AND length(session_fingerprint) = 64
        AND session_fingerprint = lower(session_fingerprint)
        AND session_fingerprint NOT GLOB '*[^0-9a-f]*'),
    jti_fingerprint TEXT NOT NULL CHECK (
        typeof(jti_fingerprint) = 'text' AND length(jti_fingerprint) = 64
        AND jti_fingerprint = lower(jti_fingerprint)
        AND jti_fingerprint NOT GLOB '*[^0-9a-f]*'),
    canonical_payload BLOB NOT NULL CHECK (
        typeof(canonical_payload) = 'blob'
        AND length(canonical_payload) BETWEEN 1 AND 4096)
);

CREATE INDEX IF NOT EXISTS idx_service_exchange_audit_created
    ON service_exchange_audit_intentions (created_at_us, intention_id);

CREATE TABLE IF NOT EXISTS service_credential_operation_fences (
    request_id            TEXT NOT NULL PRIMARY KEY CHECK (
        length(request_id) BETWEEN 1 AND 256
        AND instr(request_id, char(0)) = 0),
    operation             TEXT NOT NULL CHECK (operation IN (
        'credential_issue', 'credential_rotate')),
    operation_fingerprint BLOB NOT NULL CHECK (
        typeof(operation_fingerprint) = 'blob'
        AND length(operation_fingerprint) = 32),
    terminal_state        TEXT NOT NULL CHECK (terminal_state = 'not_committed'),
    created_at_us         INTEGER NOT NULL CHECK (created_at_us > 0)
);

CREATE TABLE IF NOT EXISTS service_credential_handoff_dispositions (
    disposition_id TEXT NOT NULL PRIMARY KEY CHECK (typeof(disposition_id) = 'text'
        AND length(disposition_id) = 36 AND instr(disposition_id, char(0)) = 0),
    semantic_key BLOB NOT NULL UNIQUE CHECK (typeof(semantic_key) = 'blob'
        AND length(semantic_key) = 32),
    original_request_id TEXT NOT NULL CHECK (typeof(original_request_id) = 'text'
        AND length(original_request_id) = 27 AND instr(original_request_id, char(0)) = 0),
    escrow_id TEXT NOT NULL CHECK (typeof(escrow_id) = 'text'
        AND length(escrow_id) = 36 AND instr(escrow_id, char(0)) = 0),
    binding_digest BLOB NOT NULL CHECK (typeof(binding_digest) = 'blob'
        AND length(binding_digest) = 32),
    successor_credential_id TEXT CHECK (successor_credential_id IS NULL OR
        (typeof(successor_credential_id) = 'text'
        AND length(successor_credential_id) = 31
        AND substr(successor_credential_id, 1, 4) = 'wlc_'
        AND instr(successor_credential_id, char(0)) = 0)),
    successor_issuance_generation INTEGER CHECK (successor_issuance_generation IS NULL
        OR successor_issuance_generation >= 1),
    actor_subject_id TEXT NOT NULL CHECK (typeof(actor_subject_id) = 'text'
        AND length(actor_subject_id) BETWEEN 1 AND 128
        AND instr(actor_subject_id, char(0)) = 0),
    reason TEXT NOT NULL CHECK (reason IN ('not_committed', 'operation_expired',
        'operation_cancelled', 'successor_expired', 'successor_revoked', 'delivered')),
    outcome TEXT NOT NULL CHECK (outcome IN ('terminal_not_committed', 'attention_required',
        'operator_action_required', 'escrow_deleted')),
    audit_id TEXT NOT NULL UNIQUE CHECK (typeof(audit_id) = 'text'
        AND length(audit_id) = 36 AND instr(audit_id, char(0)) = 0),
    created_at_us INTEGER NOT NULL CHECK (created_at_us > 0),
    CHECK ((reason = 'not_committed' AND outcome = 'terminal_not_committed'
            AND successor_credential_id IS NULL
            AND successor_issuance_generation IS NULL)
        OR (reason <> 'not_committed' AND binding_digest <> zeroblob(32)
            AND successor_credential_id IS NOT NULL
            AND successor_issuance_generation IS NOT NULL AND (
        (reason IN ('operation_expired', 'operation_cancelled')
            AND outcome = 'attention_required')
        OR (reason IN ('successor_expired', 'successor_revoked')
            AND outcome = 'operator_action_required')
        OR (reason = 'delivered' AND outcome = 'escrow_deleted'))))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_service_handoff_disposition_exact
    ON service_credential_handoff_dispositions (
        original_request_id, reason, outcome, escrow_id, binding_digest,
        coalesce(successor_credential_id, ''),
        coalesce(successor_issuance_generation, 0));

CREATE TABLE IF NOT EXISTS service_credential_handoff_cancellation_claims (
    cancellation_request_id TEXT NOT NULL PRIMARY KEY CHECK (
        typeof(cancellation_request_id) = 'text' AND length(cancellation_request_id) = 27
        AND instr(cancellation_request_id, char(0)) = 0),
    request_fingerprint BLOB NOT NULL CHECK (typeof(request_fingerprint) = 'blob'
        AND length(request_fingerprint) = 32),
    decision_request_id TEXT NOT NULL UNIQUE CHECK (typeof(decision_request_id) = 'text'
        AND length(decision_request_id) = 27 AND instr(decision_request_id, char(0)) = 0),
    original_request_id TEXT NOT NULL CHECK (typeof(original_request_id) = 'text'
        AND length(original_request_id) = 27 AND instr(original_request_id, char(0)) = 0),
    original_actor_subject_id TEXT NOT NULL CHECK (typeof(original_actor_subject_id) = 'text'
        AND length(original_actor_subject_id) BETWEEN 1 AND 128
        AND instr(original_actor_subject_id, char(0)) = 0),
    current_actor_subject_id TEXT NOT NULL CHECK (typeof(current_actor_subject_id) = 'text'
        AND length(current_actor_subject_id) BETWEEN 1 AND 128
        AND instr(current_actor_subject_id, char(0)) = 0),
    resolution TEXT NOT NULL CHECK (
        resolution IN ('committed_attention', 'terminal_not_committed')),
    escrow_id TEXT NOT NULL CHECK (typeof(escrow_id) = 'text'
        AND length(escrow_id) = 36 AND instr(escrow_id, char(0)) = 0),
    binding_digest BLOB NOT NULL CHECK (typeof(binding_digest) = 'blob'
        AND length(binding_digest) = 32),
    successor_credential_id TEXT CHECK (successor_credential_id IS NULL OR (
        typeof(successor_credential_id) = 'text' AND length(successor_credential_id) = 31
        AND substr(successor_credential_id, 1, 4) = 'wlc_'
        AND instr(successor_credential_id, char(0)) = 0)),
    successor_issuance_generation INTEGER CHECK (
        successor_issuance_generation IS NULL OR successor_issuance_generation >= 1),
    operation TEXT NOT NULL CHECK (operation IN ('issue', 'rotate')),
    target_a TEXT NOT NULL CHECK (typeof(target_a) = 'text'
        AND length(target_a) BETWEEN 1 AND 128 AND instr(target_a, char(0)) = 0),
    target_b TEXT CHECK (target_b IS NULL OR (typeof(target_b) = 'text'
        AND length(target_b) BETWEEN 1 AND 128 AND instr(target_b, char(0)) = 0)),
    target_digest BLOB NOT NULL CHECK (typeof(target_digest) = 'blob'
        AND length(target_digest) = 32 AND target_digest <> zeroblob(32)),
    maintenance_proof_digest BLOB NOT NULL CHECK (
        typeof(maintenance_proof_digest) = 'blob' AND length(maintenance_proof_digest) = 32
        AND maintenance_proof_digest <> zeroblob(32)),
    deadline_at_us INTEGER NOT NULL CHECK (deadline_at_us > 0),
    disposition_id TEXT NOT NULL UNIQUE CHECK (typeof(disposition_id) = 'text'
        AND length(disposition_id) = 36 AND instr(disposition_id, char(0)) = 0),
    audit_id TEXT NOT NULL UNIQUE CHECK (typeof(audit_id) = 'text'
        AND length(audit_id) = 36 AND instr(audit_id, char(0)) = 0),
    created_at_us INTEGER NOT NULL CHECK (created_at_us > 0),
    CHECK (original_request_id <> cancellation_request_id
        AND original_request_id <> decision_request_id
        AND cancellation_request_id <> decision_request_id),
    CHECK (original_actor_subject_id <> current_actor_subject_id),
    CHECK ((operation = 'issue' AND target_b IS NOT NULL)
        OR (operation = 'rotate' AND target_b IS NULL)),
    CHECK ((resolution = 'committed_attention' AND binding_digest <> zeroblob(32)
            AND successor_credential_id IS NOT NULL
            AND successor_issuance_generation IS NOT NULL)
        OR (resolution = 'terminal_not_committed' AND binding_digest = zeroblob(32)
            AND successor_credential_id IS NULL
            AND successor_issuance_generation IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_service_handoff_cancellation_exact
    ON service_credential_handoff_cancellation_claims (
        original_request_id);

CREATE TABLE IF NOT EXISTS service_credential_handoff_remediation_actions (
    remediation_request_id TEXT NOT NULL PRIMARY KEY CHECK (
        typeof(remediation_request_id) = 'text' AND length(remediation_request_id) = 27
        AND instr(remediation_request_id, char(0)) = 0),
    request_fingerprint BLOB NOT NULL CHECK (typeof(request_fingerprint) = 'blob'
        AND length(request_fingerprint) = 32
        AND request_fingerprint <> zeroblob(32)),
    incident_fingerprint BLOB NOT NULL CHECK (
        typeof(incident_fingerprint) = 'blob' AND length(incident_fingerprint) = 32
        AND incident_fingerprint <> zeroblob(32)),
    decision_request_id TEXT NOT NULL UNIQUE CHECK (typeof(decision_request_id) = 'text'
        AND length(decision_request_id) = 27
        AND instr(decision_request_id, char(0)) = 0),
    original_request_id TEXT NOT NULL CHECK (typeof(original_request_id) = 'text'
        AND length(original_request_id) = 27 AND instr(original_request_id, char(0)) = 0),
    original_actor_subject_id TEXT NOT NULL CHECK (typeof(original_actor_subject_id) = 'text'
        AND length(original_actor_subject_id) BETWEEN 1 AND 128
        AND instr(original_actor_subject_id, char(0)) = 0),
    current_actor_subject_id TEXT NOT NULL CHECK (typeof(current_actor_subject_id) = 'text'
        AND length(current_actor_subject_id) BETWEEN 1 AND 128
        AND instr(current_actor_subject_id, char(0)) = 0),
    source_kind TEXT NOT NULL CHECK (
        source_kind IN ('committed_attention', 'operator_action_required')),
    journal_snapshot_digest BLOB NOT NULL CHECK (
        typeof(journal_snapshot_digest) = 'blob' AND length(journal_snapshot_digest) = 32
        AND journal_snapshot_digest <> zeroblob(32)),
    observed_state TEXT NOT NULL CHECK (observed_state IN ('server_committed',
        'publication_planned', 'publication_prepared', 'file_published',
        'cleanup_required', 'operator_action_required')),
    source_disposition_id TEXT CHECK (source_disposition_id IS NULL OR (
        typeof(source_disposition_id) = 'text' AND length(source_disposition_id) = 36
        AND instr(source_disposition_id, char(0)) = 0)),
    source_audit_id TEXT CHECK (source_audit_id IS NULL OR (
        typeof(source_audit_id) = 'text' AND length(source_audit_id) = 36
        AND instr(source_audit_id, char(0)) = 0)),
    source_reason TEXT CHECK (
        source_reason IS NULL OR source_reason IN ('operation_cancelled', 'operation_expired')),
    oar_source_state TEXT CHECK (oar_source_state IS NULL OR oar_source_state IN (
        'server_committed', 'publication_planned', 'publication_prepared',
        'file_published', 'cleanup_required')),
    oar_cause TEXT CHECK (oar_cause IS NULL OR oar_cause IN ('receipt_foreign',
        'receipt_uncertain', 'escrow_foreign', 'escrow_uncertain',
        'successor_revoked', 'successor_expired', 'explicit_hold', 'escrow_missing')),
    resume_target_state TEXT CHECK (resume_target_state IS NULL OR resume_target_state IN (
        'server_committed', 'publication_planned', 'publication_prepared',
        'file_published', 'cleanup_required')),
    escrow_id TEXT NOT NULL CHECK (typeof(escrow_id) = 'text'
        AND length(escrow_id) = 36 AND instr(escrow_id, char(0)) = 0),
    binding_digest BLOB NOT NULL CHECK (typeof(binding_digest) = 'blob'
        AND length(binding_digest) = 32 AND binding_digest <> zeroblob(32)),
    successor_credential_id TEXT NOT NULL CHECK (typeof(successor_credential_id) = 'text'
        AND length(successor_credential_id) = 31
        AND substr(successor_credential_id, 1, 4) = 'wlc_'
        AND instr(successor_credential_id, char(0)) = 0),
    successor_issuance_generation INTEGER NOT NULL CHECK (successor_issuance_generation >= 1),
    action TEXT NOT NULL CHECK (action IN ('resume', 'revoke_and_wipe')),
    confirmation_version INTEGER NOT NULL CHECK (confirmation_version IN (0, 1)),
    confirmed INTEGER NOT NULL CHECK (confirmed IN (0, 1)
        AND typeof(confirmed) = 'integer'),
    outcome TEXT NOT NULL CHECK (outcome IN ('recorded', 'revoked_and_wiped',
        'expired_and_wiped', 'already_revoked_and_wiped')),
    escrow_outcome TEXT NOT NULL CHECK (
        escrow_outcome IN ('retained', 'deleted', 'already_absent')),
    credential_generation_after INTEGER NOT NULL CHECK (credential_generation_after >= 1),
    revoke_event_id INTEGER CHECK (revoke_event_id IS NULL OR revoke_event_id > 0),
    revoke_event_generation INTEGER CHECK (
        revoke_event_generation IS NULL OR revoke_event_generation >= 1),
    revoke_event_request_id TEXT CHECK (revoke_event_request_id IS NULL OR (
        typeof(revoke_event_request_id) = 'text'
        AND length(revoke_event_request_id) BETWEEN 1 AND 256
        AND instr(revoke_event_request_id, char(0)) = 0)),
    revoke_event_actor_subject_id TEXT CHECK (revoke_event_actor_subject_id IS NULL OR (
        typeof(revoke_event_actor_subject_id) = 'text'
        AND length(revoke_event_actor_subject_id) BETWEEN 1 AND 128
        AND instr(revoke_event_actor_subject_id, char(0)) = 0)),
    revoke_event_created_at_us INTEGER CHECK (
        revoke_event_created_at_us IS NULL OR revoke_event_created_at_us > 0),
    audit_id TEXT NOT NULL UNIQUE CHECK (typeof(audit_id) = 'text'
        AND length(audit_id) = 36 AND instr(audit_id, char(0)) = 0),
    created_at_us INTEGER NOT NULL CHECK (created_at_us > 0),
    CHECK (original_request_id <> remediation_request_id
        AND original_request_id <> decision_request_id
        AND remediation_request_id <> decision_request_id),
    CHECK (original_actor_subject_id <> current_actor_subject_id),
    CHECK ((source_kind = 'committed_attention'
            AND observed_state IN ('server_committed', 'publication_planned',
                'publication_prepared', 'file_published', 'cleanup_required')
            AND source_disposition_id IS NOT NULL AND source_audit_id IS NOT NULL
            AND source_reason IS NOT NULL AND oar_source_state IS NULL
            AND oar_cause IS NULL AND resume_target_state IS NULL)
        OR (source_kind = 'operator_action_required'
            AND observed_state = 'operator_action_required'
            AND source_disposition_id IS NULL AND source_audit_id IS NULL
            AND source_reason IS NULL AND oar_source_state IS NOT NULL
            AND oar_cause IS NOT NULL
            AND resume_target_state = oar_source_state)),
    CHECK (NOT (oar_source_state = 'server_committed'
        AND oar_cause IN ('receipt_foreign', 'receipt_uncertain'))),
    CHECK (NOT (action = 'resume' AND oar_cause IN (
        'successor_revoked', 'successor_expired', 'escrow_missing'))),
    CHECK (escrow_outcome <> 'already_absent'
        OR (source_kind = 'operator_action_required'
            AND oar_cause = 'escrow_missing' AND action = 'revoke_and_wipe')),
    CHECK ((action = 'resume' AND confirmation_version = 0 AND confirmed = 0
            AND outcome = 'recorded' AND escrow_outcome = 'retained'
            AND credential_generation_after = successor_issuance_generation
            AND revoke_event_id IS NULL AND revoke_event_generation IS NULL
            AND revoke_event_request_id IS NULL AND revoke_event_actor_subject_id IS NULL
            AND revoke_event_created_at_us IS NULL)
        OR (action = 'revoke_and_wipe' AND confirmation_version = 1 AND confirmed = 1
            AND outcome IN ('revoked_and_wiped',
            'expired_and_wiped', 'already_revoked_and_wiped')
            AND escrow_outcome IN ('deleted', 'already_absent')
            AND ((outcome = 'expired_and_wiped'
                    AND credential_generation_after = successor_issuance_generation
                    AND revoke_event_id IS NULL AND revoke_event_generation IS NULL
                    AND revoke_event_request_id IS NULL
                    AND revoke_event_actor_subject_id IS NULL
                    AND revoke_event_created_at_us IS NULL)
                OR (outcome IN ('revoked_and_wiped', 'already_revoked_and_wiped')
                    AND successor_issuance_generation < 9223372036854775807
                    AND credential_generation_after = successor_issuance_generation + 1
                    AND revoke_event_id IS NOT NULL AND revoke_event_generation IS NOT NULL
                    AND revoke_event_generation = credential_generation_after
                    AND revoke_event_request_id IS NOT NULL
                    AND revoke_event_actor_subject_id IS NOT NULL
                    AND revoke_event_created_at_us IS NOT NULL
                    AND (outcome <> 'revoked_and_wiped'
                        OR (revoke_event_request_id = remediation_request_id
                            AND revoke_event_actor_subject_id = current_actor_subject_id
                            AND revoke_event_created_at_us = created_at_us))))))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_service_handoff_remediation_incident
    ON service_credential_handoff_remediation_actions (incident_fingerprint);

CREATE UNIQUE INDEX IF NOT EXISTS idx_service_handoff_completed_revoke
    ON service_credential_handoff_remediation_actions (
        original_request_id, escrow_id, binding_digest, successor_credential_id,
        successor_issuance_generation, action)
    WHERE action = 'revoke_and_wipe';

CREATE TABLE IF NOT EXISTS service_credential_handoff_retirement_receipts (
    original_request_id TEXT NOT NULL PRIMARY KEY CHECK (
        typeof(original_request_id) = 'text' AND length(original_request_id) = 27
        AND instr(original_request_id, char(0)) = 0),
    terminal_kind TEXT NOT NULL CHECK (
        terminal_kind IN ('file_published', 'operator_revoke_and_wipe')),
    raw_journal_snapshot_digest BLOB NOT NULL CHECK (
        typeof(raw_journal_snapshot_digest) = 'blob'
        AND length(raw_journal_snapshot_digest) = 32
        AND raw_journal_snapshot_digest <> zeroblob(32)),
    delivery_disposition_id TEXT CHECK (delivery_disposition_id IS NULL OR (
        typeof(delivery_disposition_id) = 'text'
        AND length(delivery_disposition_id) = 36
        AND instr(delivery_disposition_id, char(0)) = 0)),
    delivery_audit_id TEXT CHECK (delivery_audit_id IS NULL OR (
        typeof(delivery_audit_id) = 'text' AND length(delivery_audit_id) = 36
        AND instr(delivery_audit_id, char(0)) = 0)),
    delivery_proof_digest BLOB NOT NULL CHECK (
        typeof(delivery_proof_digest) = 'blob'
        AND length(delivery_proof_digest) = 32),
    revoke_remediation_request_id TEXT CHECK (
        revoke_remediation_request_id IS NULL OR (
        typeof(revoke_remediation_request_id) = 'text'
        AND length(revoke_remediation_request_id) = 27
        AND instr(revoke_remediation_request_id, char(0)) = 0)),
    revoke_audit_id TEXT CHECK (revoke_audit_id IS NULL OR (
        typeof(revoke_audit_id) = 'text' AND length(revoke_audit_id) = 36
        AND instr(revoke_audit_id, char(0)) = 0)),
    revoke_event_id INTEGER CHECK (revoke_event_id IS NULL OR revoke_event_id > 0),
    resume_remediation_request_id TEXT CHECK (
        resume_remediation_request_id IS NULL OR (
        typeof(resume_remediation_request_id) = 'text'
        AND length(resume_remediation_request_id) = 27
        AND instr(resume_remediation_request_id, char(0)) = 0)),
    resume_audit_id TEXT CHECK (resume_audit_id IS NULL OR (
        typeof(resume_audit_id) = 'text' AND length(resume_audit_id) = 36
        AND instr(resume_audit_id, char(0)) = 0)),
    remediation_source_snapshot_digest BLOB CHECK (
        remediation_source_snapshot_digest IS NULL OR (
        typeof(remediation_source_snapshot_digest) = 'blob'
        AND length(remediation_source_snapshot_digest) = 32
        AND remediation_source_snapshot_digest <> zeroblob(32))),
    remediation_request_fingerprint BLOB CHECK (
        remediation_request_fingerprint IS NULL OR (
        typeof(remediation_request_fingerprint) = 'blob'
        AND length(remediation_request_fingerprint) = 32
        AND remediation_request_fingerprint <> zeroblob(32))),
    retention_basis_at_us INTEGER NOT NULL CHECK (retention_basis_at_us > 0),
    retired_at_us INTEGER NOT NULL CHECK (
        retired_at_us >= retention_basis_at_us
        AND retired_at_us - retention_basis_at_us >= 2592000000000),
    CHECK (
        (terminal_kind = 'file_published'
            AND delivery_disposition_id IS NOT NULL
            AND delivery_audit_id IS NOT NULL
            AND delivery_proof_digest <> zeroblob(32)
            AND revoke_remediation_request_id IS NULL
            AND revoke_audit_id IS NULL AND revoke_event_id IS NULL
            AND ((resume_remediation_request_id IS NULL
                    AND resume_audit_id IS NULL
                    AND remediation_source_snapshot_digest IS NULL
                    AND remediation_request_fingerprint IS NULL)
                OR (resume_remediation_request_id IS NOT NULL
                    AND resume_audit_id IS NOT NULL
                    AND remediation_source_snapshot_digest <> zeroblob(32)
                    AND remediation_request_fingerprint <> zeroblob(32))))
        OR (terminal_kind = 'operator_revoke_and_wipe'
            AND delivery_disposition_id IS NULL AND delivery_audit_id IS NULL
            AND delivery_proof_digest = zeroblob(32)
            AND revoke_remediation_request_id IS NOT NULL
            AND revoke_audit_id IS NOT NULL
            AND resume_remediation_request_id IS NULL
            AND resume_audit_id IS NULL
            AND remediation_source_snapshot_digest <> zeroblob(32)
            AND remediation_request_fingerprint <> zeroblob(32)))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_service_handoff_retirement_raw
    ON service_credential_handoff_retirement_receipts
        (raw_journal_snapshot_digest);
CREATE UNIQUE INDEX IF NOT EXISTS idx_service_handoff_retirement_delivery
    ON service_credential_handoff_retirement_receipts
        (delivery_disposition_id) WHERE delivery_disposition_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_service_handoff_retirement_revoke
    ON service_credential_handoff_retirement_receipts
        (revoke_remediation_request_id)
    WHERE revoke_remediation_request_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_service_handoff_retirement_resume
    ON service_credential_handoff_retirement_receipts
        (resume_remediation_request_id)
    WHERE resume_remediation_request_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_service_exchange_audit_no_update
BEFORE UPDATE ON service_exchange_audit_intentions
BEGIN
    SELECT RAISE(ABORT, 'service exchange audit intentions are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_exchange_audit_no_delete
BEFORE DELETE ON service_exchange_audit_intentions
BEGIN
    SELECT RAISE(ABORT, 'service exchange audit intentions are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_principals_identity_immutable
BEFORE UPDATE ON service_principals
WHEN OLD.subject_id IS NOT NEW.subject_id
    OR OLD.created_by IS NOT NEW.created_by
    OR OLD.created_at_us IS NOT NEW.created_at_us
BEGIN
    SELECT RAISE(ABORT, 'service principal identity is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_credentials_identity_immutable
BEFORE UPDATE ON service_credentials
WHEN OLD.credential_id IS NOT NEW.credential_id
    OR OLD.credential_format_version IS NOT NEW.credential_format_version
    OR OLD.subject_id IS NOT NEW.subject_id
    OR OLD.tenant_id IS NOT NEW.tenant_id
    OR OLD.verifier_version IS NOT NEW.verifier_version
    OR OLD.salt IS NOT NEW.salt
    OR OLD.verifier IS NOT NEW.verifier
    OR OLD.created_by IS NOT NEW.created_by
    OR OLD.created_at_us IS NOT NEW.created_at_us
    OR OLD.expires_at_us IS NOT NEW.expires_at_us
    OR OLD.rotated_from_id IS NOT NEW.rotated_from_id
BEGIN
    SELECT RAISE(ABORT, 'service credential identity is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_principal_events_no_update
BEFORE UPDATE ON service_principal_events
BEGIN
    SELECT RAISE(ABORT, 'service principal events are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_principal_events_no_delete
BEFORE DELETE ON service_principal_events
BEGIN
    SELECT RAISE(ABORT, 'service principal events are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_credential_events_no_update
BEFORE UPDATE ON service_credential_events
BEGIN
    SELECT RAISE(ABORT, 'service credential events are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_credential_events_no_delete
BEFORE DELETE ON service_credential_events
BEGIN
    SELECT RAISE(ABORT, 'service credential events are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_domain_requests_no_update
BEFORE UPDATE ON service_domain_requests
BEGIN
    SELECT RAISE(ABORT, 'service domain requests are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_domain_requests_no_delete
BEFORE DELETE ON service_domain_requests
BEGIN
    SELECT RAISE(ABORT, 'service domain requests are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_credential_operation_fences_no_update
BEFORE UPDATE ON service_credential_operation_fences
BEGIN
    SELECT RAISE(ABORT, 'service credential operation fences are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_credential_operation_fences_no_delete
BEFORE DELETE ON service_credential_operation_fences
BEGIN
    SELECT RAISE(ABORT, 'service credential operation fences are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_handoff_dispositions_no_update
BEFORE UPDATE ON service_credential_handoff_dispositions
BEGIN
    SELECT RAISE(ABORT, 'service credential handoff dispositions are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_handoff_dispositions_no_delete
BEFORE DELETE ON service_credential_handoff_dispositions
BEGIN
    SELECT RAISE(ABORT, 'service credential handoff dispositions are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_handoff_cancellation_no_update
BEFORE UPDATE ON service_credential_handoff_cancellation_claims
BEGIN
    SELECT RAISE(ABORT, 'service credential handoff cancellation claims are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_handoff_cancellation_no_delete
BEFORE DELETE ON service_credential_handoff_cancellation_claims
BEGIN
    SELECT RAISE(ABORT, 'service credential handoff cancellation claims are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_handoff_cancellation_no_legacy_collision
BEFORE INSERT ON service_credential_handoff_cancellation_claims
WHEN EXISTS (
    SELECT 1 FROM service_domain_requests
    WHERE request_id = NEW.cancellation_request_id
)
BEGIN
    SELECT RAISE(ABORT, 'service handoff cancellation request collides with service domain request');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_handoff_cancellation_no_remediation_collision
BEFORE INSERT ON service_credential_handoff_cancellation_claims
WHEN EXISTS (
    SELECT 1 FROM service_credential_handoff_remediation_actions
    WHERE remediation_request_id = NEW.cancellation_request_id
)
BEGIN
    SELECT RAISE(ABORT, 'service handoff cancellation request collides with remediation request');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_handoff_remediation_no_update
BEFORE UPDATE ON service_credential_handoff_remediation_actions
BEGIN
    SELECT RAISE(ABORT, 'service credential handoff remediation actions are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_handoff_remediation_no_delete
BEFORE DELETE ON service_credential_handoff_remediation_actions
BEGIN
    SELECT RAISE(ABORT, 'service credential handoff remediation actions are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_handoff_remediation_no_legacy_collision
BEFORE INSERT ON service_credential_handoff_remediation_actions
WHEN EXISTS (
    SELECT 1 FROM service_domain_requests
    WHERE request_id = NEW.remediation_request_id
)
BEGIN
    SELECT RAISE(ABORT, 'service handoff remediation request collides with service domain request');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_handoff_remediation_no_cancellation_collision
BEFORE INSERT ON service_credential_handoff_remediation_actions
WHEN EXISTS (
    SELECT 1 FROM service_credential_handoff_cancellation_claims
    WHERE cancellation_request_id = NEW.remediation_request_id
)
BEGIN
    SELECT RAISE(ABORT, 'service handoff remediation request collides with cancellation request');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_handoff_retirement_no_update
BEFORE UPDATE ON service_credential_handoff_retirement_receipts
BEGIN
    SELECT RAISE(ABORT, 'service credential handoff retirement receipts are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_handoff_retirement_no_delete
BEFORE DELETE ON service_credential_handoff_retirement_receipts
BEGIN
    SELECT RAISE(ABORT, 'service credential handoff retirement receipts are permanent');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_domain_requests_no_remediation_collision
BEFORE INSERT ON service_domain_requests
WHEN EXISTS (
    SELECT 1 FROM service_credential_handoff_remediation_actions
    WHERE remediation_request_id = NEW.request_id
)
BEGIN
    SELECT RAISE(ABORT, 'service domain request collides with service handoff remediation request');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_domain_requests_no_cancellation_collision
BEFORE INSERT ON service_domain_requests
WHEN EXISTS (
    SELECT 1 FROM service_credential_handoff_cancellation_claims
    WHERE cancellation_request_id = NEW.request_id
)
BEGIN
    SELECT RAISE(ABORT, 'service domain request collides with service handoff cancellation request');
END;

-- ---------------------------------------------------------------------------
-- Table: service_permission_remediation_receipts
-- Durable, immutable receipt for each applied #618 service-permission
-- remediation. Written once inside the apply transaction and never mutated;
-- UPDATE/DELETE are blocked by triggers so the pre/post authority snapshot
-- around each apply is a permanent, tamper-evident record for idempotent
-- replay.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS service_permission_remediation_receipts (
    request_id           TEXT PRIMARY KEY CHECK (length(request_id) BETWEEN 1 AND 64
                             AND instr(request_id, char(0)) = 0),
    actor_identity       TEXT NOT NULL CHECK (length(actor_identity) BETWEEN 1 AND 256),
    audit_id             TEXT,
    manifest_fingerprint TEXT NOT NULL CHECK (length(manifest_fingerprint) = 64),
    operation_count      INTEGER NOT NULL CHECK (operation_count >= 0),
    applied_at_us        INTEGER NOT NULL CHECK (applied_at_us > 0),
    pre_generation       INTEGER NOT NULL,
    pre_digest           TEXT NOT NULL CHECK (length(pre_digest) = 64),
    post_generation      INTEGER NOT NULL,
    post_digest          TEXT NOT NULL CHECK (length(post_digest) = 64)
);

CREATE TRIGGER IF NOT EXISTS trg_service_permission_receipt_no_update
BEFORE UPDATE ON service_permission_remediation_receipts
BEGIN
    SELECT RAISE(ABORT, 'service_permission_remediation_receipts is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_permission_receipt_no_delete
BEFORE DELETE ON service_permission_remediation_receipts
BEGIN
    SELECT RAISE(ABORT, 'service_permission_remediation_receipts is immutable');
END;

-- ---------------------------------------------------------------------------
-- Table: service_retirement_receipts
-- Caller-correlated, immutable evidence for terminal service-authority
-- mutations. Each caller request key is owned by exactly one claim namespace.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS service_retirement_receipts (
    request_id TEXT NOT NULL PRIMARY KEY CHECK (typeof(request_id) = 'text'
        AND length(request_id) = 27 AND instr(request_id, char(0)) = 0),
    receipt_version INTEGER NOT NULL CHECK (typeof(receipt_version) = 'integer'
        AND receipt_version = 1),
    operation TEXT NOT NULL CHECK (operation IN
        ('principal_disable', 'credential_revoke', 'tenant_seal')),
    resource_id TEXT NOT NULL CHECK (typeof(resource_id) = 'text'
        AND length(resource_id) BETWEEN 1 AND 255
        AND instr(resource_id, char(0)) = 0),
    tenant_id TEXT CHECK (tenant_id IS NULL OR (typeof(tenant_id) = 'text'
        AND length(tenant_id) BETWEEN 1 AND 255
        AND instr(tenant_id, char(0)) = 0)),
    actor_subject_id TEXT NOT NULL CHECK (typeof(actor_subject_id) = 'text'
        AND length(actor_subject_id) BETWEEN 1 AND 128
        AND instr(actor_subject_id, char(0)) = 0),
    input_fingerprint BLOB NOT NULL CHECK (typeof(input_fingerprint) = 'blob'
        AND length(input_fingerprint) = 32),
    outcome TEXT NOT NULL CHECK (outcome IN
        ('transitioned', 'already_terminal')),
    result_state TEXT NOT NULL CHECK (result_state IN
        ('disabled', 'revoked', 'sealed')),
    authority_generation INTEGER NOT NULL CHECK (
        typeof(authority_generation) = 'integer'
        AND authority_generation BETWEEN 1 AND 9223372036854775807),
    tenant_lifecycle_generation INTEGER CHECK (
        tenant_lifecycle_generation IS NULL OR (
        typeof(tenant_lifecycle_generation) = 'integer'
        AND tenant_lifecycle_generation BETWEEN 0 AND 9223372036854775807)),
    tenant_sealed_generation INTEGER CHECK (
        tenant_sealed_generation IS NULL OR (
        typeof(tenant_sealed_generation) = 'integer'
        AND tenant_sealed_generation BETWEEN 1 AND 9223372036854775807)),
    event_id INTEGER CHECK (event_id IS NULL OR (typeof(event_id) = 'integer'
        AND event_id > 0)),
    audit_id TEXT NOT NULL UNIQUE CHECK (typeof(audit_id) = 'text'
        AND length(audit_id) = 36 AND instr(audit_id, char(0)) = 0),
    created_at_us INTEGER NOT NULL CHECK (typeof(created_at_us) = 'integer'
        AND created_at_us > 0),
    CHECK ((operation = 'principal_disable'
            AND length(resource_id) BETWEEN 5 AND 128
            AND substr(resource_id, 1, 4) = 'svc:' AND tenant_id IS NULL
            AND result_state = 'disabled'
            AND tenant_lifecycle_generation IS NULL
            AND tenant_sealed_generation IS NULL)
        OR (operation = 'credential_revoke' AND length(resource_id) = 31
            AND substr(resource_id, 1, 4) = 'wlc_' AND tenant_id IS NOT NULL
            AND result_state = 'revoked'
            AND tenant_lifecycle_generation IS NULL
            AND tenant_sealed_generation IS NULL)
        OR (operation = 'tenant_seal' AND tenant_id = resource_id
            AND result_state = 'sealed'
            AND tenant_lifecycle_generation IS NOT NULL
            AND tenant_sealed_generation IS NOT NULL AND event_id IS NULL)),
    CHECK ((outcome = 'already_terminal' AND event_id IS NULL)
        OR outcome = 'transitioned'),
    CHECK (operation = 'tenant_seal' OR outcome = 'already_terminal'
        OR event_id IS NOT NULL),
    FOREIGN KEY (audit_id) REFERENCES audit_events (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_service_retirement_event
    ON service_retirement_receipts (operation, event_id)
    WHERE event_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_service_retirement_diagnostic
    ON service_retirement_receipts
        (operation, resource_id, created_at_us, request_id);

CREATE TRIGGER IF NOT EXISTS trg_service_retirement_no_update
BEFORE UPDATE ON service_retirement_receipts
BEGIN
    SELECT RAISE(ABORT, 'service retirement receipts are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_retirement_no_delete
BEFORE DELETE ON service_retirement_receipts
BEGIN
    SELECT RAISE(ABORT, 'service retirement receipts are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_retirement_no_claim_collision
BEFORE INSERT ON service_retirement_receipts WHEN
    EXISTS (SELECT 1 FROM service_domain_requests
        WHERE request_id = NEW.request_id) OR
    EXISTS (SELECT 1 FROM service_credential_operation_fences
        WHERE request_id = NEW.request_id) OR
    EXISTS (SELECT 1 FROM service_credential_handoff_escrows
        WHERE request_id = NEW.request_id) OR
    EXISTS (SELECT 1 FROM service_credential_handoff_cancellation_claims
        WHERE cancellation_request_id = NEW.request_id) OR
    EXISTS (SELECT 1 FROM service_credential_handoff_remediation_actions
        WHERE remediation_request_id = NEW.request_id) OR
    EXISTS (SELECT 1 FROM service_permission_remediation_receipts
        WHERE request_id = NEW.request_id) OR
    EXISTS (SELECT 1 FROM service_credential_handoff_retirement_receipts
        WHERE original_request_id = NEW.request_id) OR
    EXISTS (SELECT 1 FROM service_credential_handoff_dispositions
        WHERE original_request_id = NEW.request_id)
BEGIN
    SELECT RAISE(ABORT, 'service retirement request collides with existing claim');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_domain_no_retirement_collision
BEFORE INSERT ON service_domain_requests WHEN EXISTS
    (SELECT 1 FROM service_retirement_receipts
        WHERE request_id = NEW.request_id)
BEGIN
    SELECT RAISE(ABORT, 'service domain request collides with retirement receipt');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_fence_no_retirement_collision
BEFORE INSERT ON service_credential_operation_fences WHEN EXISTS
    (SELECT 1 FROM service_retirement_receipts
        WHERE request_id = NEW.request_id)
BEGIN
    SELECT RAISE(ABORT, 'service operation fence collides with retirement receipt');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_escrow_no_retirement_collision
BEFORE INSERT ON service_credential_handoff_escrows WHEN EXISTS
    (SELECT 1 FROM service_retirement_receipts
        WHERE request_id = NEW.request_id)
BEGIN
    SELECT RAISE(ABORT, 'service handoff escrow collides with retirement receipt');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_cancellation_no_retirement_collision
BEFORE INSERT ON service_credential_handoff_cancellation_claims
WHEN EXISTS (SELECT 1 FROM service_retirement_receipts
    WHERE request_id = NEW.cancellation_request_id)
BEGIN
    SELECT RAISE(ABORT, 'service cancellation claim collides with retirement receipt');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_remediation_no_retirement_collision
BEFORE INSERT ON service_credential_handoff_remediation_actions
WHEN EXISTS (SELECT 1 FROM service_retirement_receipts
    WHERE request_id = NEW.remediation_request_id)
BEGIN
    SELECT RAISE(ABORT, 'service remediation claim collides with retirement receipt');
END;

CREATE TRIGGER IF NOT EXISTS trg_service_permission_no_retirement_collision
BEFORE INSERT ON service_permission_remediation_receipts WHEN EXISTS
    (SELECT 1 FROM service_retirement_receipts
        WHERE request_id = NEW.request_id)
BEGIN
    SELECT RAISE(ABORT, 'service permission claim collides with retirement receipt');
END;

CREATE TRIGGER IF NOT EXISTS
trg_service_handoff_retirement_no_service_retirement_collision
BEFORE INSERT ON service_credential_handoff_retirement_receipts
WHEN EXISTS (SELECT 1 FROM service_retirement_receipts
    WHERE request_id = NEW.original_request_id)
BEGIN
    SELECT RAISE(ABORT, 'service handoff retirement collides with retirement receipt');
END;

CREATE TRIGGER IF NOT EXISTS
trg_service_handoff_disposition_no_retirement_collision
BEFORE INSERT ON service_credential_handoff_dispositions
WHEN EXISTS (SELECT 1 FROM service_retirement_receipts
    WHERE request_id = NEW.original_request_id)
BEGIN
    SELECT RAISE(ABORT, 'service handoff disposition collides with retirement receipt');
END;

-- ---------------------------------------------------------------------------
-- Table: policy_signatures
-- Ed25519 signatures over policy snapshots, authored by security_officer.
-- Each policy version is immutably signed; versions are monotonically
-- increasing so rollback to an unsigned state is detectable.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS policy_signatures (
    policy_version INTEGER PRIMARY KEY,
    policy_hash    BLOB    NOT NULL,   -- SHA-256 over canonical policy state
    signature      BLOB    NOT NULL,   -- Ed25519 signature (libsodium)
    signed_by      TEXT    NOT NULL,   -- security_officer identifier
    signed_at      INTEGER NOT NULL    -- Unix epoch (seconds)
);

-- ---------------------------------------------------------------------------
-- Table: totp_enrollments
-- Per-principal TOTP enrollment (issue #331).  One row per subject
-- holds the RFC 6238 SHA-1 seed plus the replay watermark.  The seed
-- is the raw 20-byte BLOB; encryption-at-rest is provided by the
-- enclosing policy-store XChaCha20-Poly1305 envelope.
--
--   subject_id          principal that owns this enrollment (PK)
--   secret_blob         20-byte SHA-1 seed
--   last_verified_step  replay watermark; INT64_MIN sentinel means
--                       "never verified" (no native u64 in SQLite, so
--                       the u64 step counter is cast to gint64)
--   enrolled_at         unix seconds at enrollment time
--   id_uuidv7           libchronoid UUIDv7 minted via wyl_id_new
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS totp_enrollments (
    subject_id         TEXT    PRIMARY KEY,
    secret_blob        BLOB    NOT NULL,
    last_verified_step INTEGER NOT NULL,
    enrolled_at        INTEGER NOT NULL,
    id_uuidv7          TEXT    NOT NULL
);

-- Durable, unpublished offline-restore journals and exclusive target claims.
CREATE TABLE IF NOT EXISTS fact_offline_restore_journals (
    operation_uuid TEXT PRIMARY KEY CHECK(typeof(operation_uuid)='text' AND length(operation_uuid)=36 AND operation_uuid=lower(operation_uuid) AND length(replace(operation_uuid,'-',''))=32 AND replace(operation_uuid,'-','') NOT GLOB '*[^0-9a-f]*' AND substr(operation_uuid,9,1)='-' AND substr(operation_uuid,14,1)='-' AND substr(operation_uuid,15,1)='7' AND substr(operation_uuid,19,1)='-' AND substr(operation_uuid,20,1) GLOB '[89ab]' AND substr(operation_uuid,24,1)='-'),
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL CHECK(scope IN ('tenant','graph')),
    selected_graph_id TEXT,
    revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision BETWEEN 1 AND 9223372036854775807),
    manifest_sha256 BLOB NOT NULL CHECK(typeof(manifest_sha256)='blob' AND length(manifest_sha256)=32),
    graph_count INTEGER NOT NULL CHECK(typeof(graph_count)='integer' AND graph_count BETWEEN 1 AND 1024),
    journal_blob BLOB NOT NULL CHECK(typeof(journal_blob)='blob' AND length(journal_blob) BETWEEN 1 AND 8388608),
    created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
    updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=created_at),
    CHECK((scope='tenant' AND selected_graph_id IS NULL) OR (scope='graph' AND selected_graph_id IS NOT NULL)),
    FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id),
    FOREIGN KEY(tenant_id,selected_graph_id) REFERENCES fact_graphs(tenant_id,graph_id)
);
CREATE TABLE IF NOT EXISTS fact_offline_restore_tenant_claims (
    tenant_id TEXT PRIMARY KEY,
    operation_uuid TEXT NOT NULL UNIQUE,
    FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id),
    FOREIGN KEY(operation_uuid) REFERENCES fact_offline_restore_journals(operation_uuid) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS fact_offline_restore_graph_claims (
    tenant_id TEXT NOT NULL,
    graph_id TEXT NOT NULL,
    operation_uuid TEXT NOT NULL UNIQUE,
    PRIMARY KEY(tenant_id,graph_id),
    FOREIGN KEY(tenant_id,graph_id) REFERENCES fact_graphs(tenant_id,graph_id),
    FOREIGN KEY(operation_uuid) REFERENCES fact_offline_restore_journals(operation_uuid) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS fact_offline_restore_receipts (
    operation_uuid TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL CHECK(scope IN ('tenant','graph')),
    selected_graph_id TEXT,
    manifest_sha256 BLOB NOT NULL CHECK(typeof(manifest_sha256)='blob' AND length(manifest_sha256)=32),
    final_revision INTEGER NOT NULL CHECK(typeof(final_revision)='integer' AND final_revision>=1),
    terminal_state TEXT NOT NULL CHECK(terminal_state IN ('aborted','committed')),
    completed_at INTEGER NOT NULL CHECK(typeof(completed_at)='integer' AND completed_at>=0),
    graph_count INTEGER NOT NULL DEFAULT 0 CHECK(typeof(graph_count)='integer' AND graph_count BETWEEN 0 AND 1024),
    terminal_proof TEXT NOT NULL DEFAULT 'proved' CHECK(terminal_proof IN ('proved','forced') AND (terminal_proof='proved' OR (terminal_state='committed' AND scope='tenant'))),
    CHECK((scope='tenant' AND selected_graph_id IS NULL) OR (scope='graph' AND selected_graph_id IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS fact_offline_restore_terminal_history (
    operation_uuid TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL CHECK(scope IN ('tenant','graph')),
    graph_id TEXT NOT NULL,
    replacement_uuid TEXT NOT NULL,
    old_provisioning_uuid TEXT NOT NULL,
    store_uuid TEXT NOT NULL,
    tenant_lifecycle_generation INTEGER NOT NULL,
    tenant_reconciliation_generation INTEGER NOT NULL,
    graph_lifecycle_generation INTEGER NOT NULL,
    graph_reconciliation_generation INTEGER NOT NULL,
    journal_revision INTEGER NOT NULL,
    companion_basename TEXT NOT NULL,
    phase TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    terminal_lifecycle_state TEXT NOT NULL DEFAULT 'active' CHECK(terminal_lifecycle_state IN ('active','sealed','degraded')),
    PRIMARY KEY(operation_uuid,graph_id),
    FOREIGN KEY(operation_uuid) REFERENCES fact_offline_restore_receipts(operation_uuid)
        DEFERRABLE INITIALLY DEFERRED
);
CREATE TABLE IF NOT EXISTS fact_offline_restore_terminal_guard (
    operation_uuid TEXT PRIMARY KEY,
    FOREIGN KEY(operation_uuid) REFERENCES fact_offline_restore_receipts(operation_uuid)
);
CREATE TRIGGER IF NOT EXISTS fact_offline_restore_terminal_history_no_update
BEFORE UPDATE ON fact_offline_restore_terminal_history BEGIN
    SELECT RAISE(ABORT,'restore terminal history is immutable');
END;
CREATE TRIGGER IF NOT EXISTS fact_offline_restore_terminal_history_no_delete
BEFORE DELETE ON fact_offline_restore_terminal_history BEGIN
    SELECT RAISE(ABORT,'restore terminal history is permanent');
END;
CREATE INDEX IF NOT EXISTS idx_fact_offline_restore_journals_unfinished
    ON fact_offline_restore_journals(tenant_id,operation_uuid);
CREATE TRIGGER IF NOT EXISTS fact_offline_restore_journal_update_guard
BEFORE UPDATE ON fact_offline_restore_journals BEGIN
    SELECT CASE WHEN NEW.operation_uuid!=OLD.operation_uuid OR NEW.tenant_id!=OLD.tenant_id OR NEW.scope!=OLD.scope OR NEW.selected_graph_id IS NOT OLD.selected_graph_id OR NEW.manifest_sha256!=OLD.manifest_sha256 OR NEW.graph_count!=OLD.graph_count OR NEW.created_at!=OLD.created_at OR NEW.revision!=OLD.revision+1 OR NEW.updated_at<OLD.updated_at THEN RAISE(ABORT,'invalid restore journal update') END;
END;
CREATE TRIGGER IF NOT EXISTS fact_offline_restore_journal_delete_guard
BEFORE DELETE ON fact_offline_restore_journals
WHEN EXISTS(SELECT 1 FROM fact_offline_restore_tenant_claims WHERE operation_uuid=OLD.operation_uuid) OR EXISTS(SELECT 1 FROM fact_offline_restore_graph_claims WHERE operation_uuid=OLD.operation_uuid) OR EXISTS(SELECT 1 FROM fact_graph_restore_replacements WHERE restore_operation_uuid=OLD.operation_uuid) OR EXISTS(SELECT 1 FROM fact_tenant_restore_replacements WHERE restore_operation_uuid=OLD.operation_uuid) OR NOT EXISTS(SELECT 1 FROM fact_offline_restore_terminal_guard g JOIN fact_offline_restore_receipts r ON r.operation_uuid=g.operation_uuid WHERE g.operation_uuid=OLD.operation_uuid AND r.terminal_state IN ('aborted','committed'))
BEGIN SELECT RAISE(ABORT,'restore claims remain'); END;
CREATE TRIGGER IF NOT EXISTS fact_offline_restore_tenant_claim_insert_guard
BEFORE INSERT ON fact_offline_restore_tenant_claims BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM fact_offline_restore_journals WHERE operation_uuid=NEW.operation_uuid AND tenant_id=NEW.tenant_id AND scope='tenant' AND selected_graph_id IS NULL) OR EXISTS(SELECT 1 FROM fact_offline_restore_graph_claims WHERE tenant_id=NEW.tenant_id) THEN RAISE(ABORT,'invalid tenant restore claim') END;
END;
CREATE TRIGGER IF NOT EXISTS fact_offline_restore_graph_claim_insert_guard
BEFORE INSERT ON fact_offline_restore_graph_claims BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM fact_offline_restore_journals WHERE operation_uuid=NEW.operation_uuid AND tenant_id=NEW.tenant_id AND scope='graph' AND selected_graph_id=NEW.graph_id) OR EXISTS(SELECT 1 FROM fact_offline_restore_tenant_claims WHERE tenant_id=NEW.tenant_id) THEN RAISE(ABORT,'invalid graph restore claim') END;
END;
CREATE TRIGGER IF NOT EXISTS fact_offline_restore_tenant_claim_update_guard
BEFORE UPDATE ON fact_offline_restore_tenant_claims BEGIN SELECT RAISE(ABORT,'restore tenant claims are immutable'); END;
CREATE TRIGGER IF NOT EXISTS fact_offline_restore_graph_claim_update_guard
BEFORE UPDATE ON fact_offline_restore_graph_claims BEGIN SELECT RAISE(ABORT,'restore graph claims are immutable'); END;

-- Graph restore replacement reservations retain the old ACTIVE provisioning row.
CREATE TABLE IF NOT EXISTS fact_graph_restore_replacements (restore_operation_uuid TEXT PRIMARY KEY,replacement_uuid TEXT NOT NULL UNIQUE CHECK(typeof(replacement_uuid)='text' AND length(replacement_uuid)=36 AND replacement_uuid=lower(replacement_uuid) AND substr(replacement_uuid,15,1)='7' AND substr(replacement_uuid,20,1) GLOB '[89ab]' AND length(replace(replacement_uuid,'-',''))=32 AND replace(replacement_uuid,'-','') NOT GLOB '*[^0-9a-f]*' AND substr(replacement_uuid,9,1)='-' AND substr(replacement_uuid,14,1)='-' AND substr(replacement_uuid,19,1)='-' AND substr(replacement_uuid,24,1)='-'),tenant_id TEXT NOT NULL,graph_id TEXT NOT NULL,old_provisioning_uuid TEXT NOT NULL CHECK(old_provisioning_uuid!=replacement_uuid),store_uuid TEXT NOT NULL,tenant_lifecycle_generation INTEGER NOT NULL CHECK(tenant_lifecycle_generation>0),tenant_reconciliation_generation INTEGER NOT NULL CHECK(tenant_reconciliation_generation>0),graph_lifecycle_generation INTEGER NOT NULL CHECK(graph_lifecycle_generation>0),graph_reconciliation_generation INTEGER NOT NULL CHECK(graph_reconciliation_generation>=0),journal_revision INTEGER NOT NULL CHECK(journal_revision>0),companion_basename TEXT NOT NULL CHECK(companion_basename='provision-' || replacement_uuid || '.sqlite'),phase TEXT NOT NULL CHECK(phase IN ('reserved','companion_synced','verified')) ,attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt>=0),created_at INTEGER NOT NULL CHECK(created_at>=0),updated_at INTEGER NOT NULL CHECK(updated_at>=created_at),UNIQUE(tenant_id,graph_id),UNIQUE(old_provisioning_uuid),FOREIGN KEY(restore_operation_uuid) REFERENCES fact_offline_restore_journals(operation_uuid) ON DELETE RESTRICT,FOREIGN KEY(tenant_id,graph_id) REFERENCES fact_graphs(tenant_id,graph_id));
CREATE TRIGGER IF NOT EXISTS fact_graph_restore_replacement_insert_guard BEFORE INSERT ON fact_graph_restore_replacements BEGIN SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM fact_offline_restore_journals AS j JOIN fact_offline_restore_graph_claims AS c ON c.operation_uuid=j.operation_uuid WHERE j.operation_uuid=NEW.restore_operation_uuid AND j.scope='graph' AND j.tenant_id=NEW.tenant_id AND j.selected_graph_id=NEW.graph_id AND j.revision=NEW.journal_revision AND c.tenant_id=NEW.tenant_id AND c.graph_id=NEW.graph_id) OR NOT EXISTS(SELECT 1 FROM tenants AS t WHERE t.tenant_id=NEW.tenant_id AND t.lifecycle_state='sealed' AND t.lifecycle_generation=NEW.tenant_lifecycle_generation AND t.reconciliation_generation=NEW.tenant_reconciliation_generation) OR NOT EXISTS(SELECT 1 FROM fact_graphs AS g WHERE g.tenant_id=NEW.tenant_id AND g.graph_id=NEW.graph_id AND g.lifecycle_state='sealed' AND g.store_uuid=NEW.store_uuid AND g.lifecycle_generation=NEW.graph_lifecycle_generation AND g.reconciliation_generation=NEW.graph_reconciliation_generation) THEN RAISE(ABORT,'restore replacement authority mismatch') END; END;
CREATE TRIGGER IF NOT EXISTS fact_graph_restore_replacement_update_guard BEFORE UPDATE ON fact_graph_restore_replacements BEGIN SELECT CASE WHEN NEW.restore_operation_uuid IS NOT OLD.restore_operation_uuid OR NEW.replacement_uuid IS NOT OLD.replacement_uuid OR NEW.tenant_id IS NOT OLD.tenant_id OR NEW.graph_id IS NOT OLD.graph_id OR NEW.old_provisioning_uuid IS NOT OLD.old_provisioning_uuid OR NEW.store_uuid IS NOT OLD.store_uuid OR NEW.tenant_lifecycle_generation IS NOT OLD.tenant_lifecycle_generation OR NEW.tenant_reconciliation_generation IS NOT OLD.tenant_reconciliation_generation OR NEW.graph_lifecycle_generation IS NOT OLD.graph_lifecycle_generation OR NEW.graph_reconciliation_generation IS NOT OLD.graph_reconciliation_generation OR NEW.journal_revision IS NOT OLD.journal_revision OR NEW.companion_basename IS NOT OLD.companion_basename OR NEW.created_at IS NOT OLD.created_at OR NEW.updated_at<OLD.updated_at OR NEW.attempt<OLD.attempt OR NEW.attempt>OLD.attempt+1 OR (NEW.attempt!=OLD.attempt AND NEW.phase!=OLD.phase) OR NOT (NEW.phase=OLD.phase OR (OLD.phase='reserved' AND NEW.phase='companion_synced') OR (OLD.phase='companion_synced' AND NEW.phase='verified')) THEN RAISE(ABORT,'invalid restore replacement update') END; END;
CREATE TRIGGER IF NOT EXISTS fact_graph_restore_replacement_delete_guard BEFORE DELETE ON fact_graph_restore_replacements WHEN NOT EXISTS(SELECT 1 FROM fact_offline_restore_terminal_guard g JOIN fact_offline_restore_receipts r ON r.operation_uuid=g.operation_uuid JOIN fact_offline_restore_terminal_history h ON h.operation_uuid=g.operation_uuid AND h.graph_id=OLD.graph_id AND h.replacement_uuid=OLD.replacement_uuid WHERE g.operation_uuid=OLD.restore_operation_uuid AND r.terminal_state='committed' AND r.scope='graph') BEGIN SELECT RAISE(ABORT,'restore replacement is recovery owned'); END;

-- Permanent tenant deletion journal and grant fences (#1340).
CREATE TABLE IF NOT EXISTS tenant_delete_journals (tenant_id TEXT PRIMARY KEY,request_id TEXT NOT NULL UNIQUE,actor TEXT NOT NULL,owner TEXT NOT NULL,capacity TEXT NOT NULL CHECK(capacity IN ('owner','system_admin')),manifest TEXT NOT NULL,audit_id TEXT NOT NULL UNIQUE,removed_rows INTEGER NOT NULL DEFAULT 0 CHECK(removed_rows>=0),phase TEXT NOT NULL CHECK(phase IN ('purging','cleanup','complete')),created_at_us INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tenant_delete_rows (tenant_id TEXT NOT NULL,table_name TEXT NOT NULL,row_id INTEGER NOT NULL,PRIMARY KEY(tenant_id,table_name,row_id),FOREIGN KEY(tenant_id) REFERENCES tenant_delete_journals(tenant_id));
CREATE TRIGGER IF NOT EXISTS tenant_delete_no_reuse BEFORE INSERT ON tenants WHEN EXISTS(SELECT 1 FROM tenant_delete_journals WHERE tenant_id=NEW.tenant_id) BEGIN SELECT RAISE(ABORT,'tenant id permanently deleted'); END;
CREATE TRIGGER IF NOT EXISTS tenant_delete_immutable BEFORE UPDATE ON tenant_delete_journals WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.request_id IS NOT OLD.request_id OR NEW.actor IS NOT OLD.actor OR NEW.owner IS NOT OLD.owner OR NEW.capacity IS NOT OLD.capacity OR NEW.manifest IS NOT OLD.manifest OR NEW.audit_id IS NOT OLD.audit_id OR NEW.created_at_us IS NOT OLD.created_at_us OR NOT ((OLD.phase='purging' AND NEW.phase='cleanup') OR (OLD.phase='cleanup' AND NEW.phase='complete' AND NEW.removed_rows=OLD.removed_rows)) BEGIN SELECT RAISE(ABORT,'immutable tenant deletion'); END;
CREATE TRIGGER IF NOT EXISTS tenant_delete_permanent BEFORE DELETE ON tenant_delete_journals BEGIN SELECT RAISE(ABORT,'permanent tenant tombstone'); END;
CREATE TRIGGER IF NOT EXISTS tenant_deleted_role_memberships_INSERT BEFORE INSERT ON role_memberships WHEN EXISTS(SELECT 1 FROM tenant_delete_journals WHERE tenant_id=NEW.scope) BEGIN SELECT RAISE(ABORT,'tenant id permanently deleted'); END;
CREATE TRIGGER IF NOT EXISTS tenant_deleted_role_memberships_UPDATE BEFORE UPDATE ON role_memberships WHEN EXISTS(SELECT 1 FROM tenant_delete_journals WHERE tenant_id=NEW.scope) BEGIN SELECT RAISE(ABORT,'tenant id permanently deleted'); END;
CREATE TRIGGER IF NOT EXISTS tenant_deleted_direct_permissions_INSERT BEFORE INSERT ON direct_permissions WHEN EXISTS(SELECT 1 FROM tenant_delete_journals WHERE tenant_id=NEW.scope) BEGIN SELECT RAISE(ABORT,'tenant id permanently deleted'); END;
CREATE TRIGGER IF NOT EXISTS tenant_deleted_direct_permissions_UPDATE BEFORE UPDATE ON direct_permissions WHEN EXISTS(SELECT 1 FROM tenant_delete_journals WHERE tenant_id=NEW.scope) BEGIN SELECT RAISE(ABORT,'tenant id permanently deleted'); END;
CREATE TRIGGER IF NOT EXISTS tenant_deleted_permission_states_INSERT BEFORE INSERT ON permission_states WHEN EXISTS(SELECT 1 FROM tenant_delete_journals WHERE tenant_id=NEW.scope) BEGIN SELECT RAISE(ABORT,'tenant id permanently deleted'); END;
CREATE TRIGGER IF NOT EXISTS tenant_deleted_permission_states_UPDATE BEFORE UPDATE ON permission_states WHEN EXISTS(SELECT 1 FROM tenant_delete_journals WHERE tenant_id=NEW.scope) BEGIN SELECT RAISE(ABORT,'tenant id permanently deleted'); END;
CREATE TRIGGER IF NOT EXISTS tenant_delete_insert BEFORE INSERT ON tenant_delete_journals WHEN EXISTS(SELECT 1 FROM tenant_delete_journals WHERE tenant_id=NEW.tenant_id OR request_id=NEW.request_id OR audit_id=NEW.audit_id) BEGIN SELECT RAISE(ABORT,'permanent tenant tombstone'); END;
CREATE TRIGGER IF NOT EXISTS tenant_delete_no_rename BEFORE UPDATE OF tenant_id ON tenants WHEN EXISTS(SELECT 1 FROM tenant_delete_journals WHERE tenant_id=NEW.tenant_id) BEGIN SELECT RAISE(ABORT,'tenant id permanently deleted'); END;
-- Human user lifecycle (#1337).
CREATE TABLE IF NOT EXISTS human_users(subject_id TEXT PRIMARY KEY CHECK(length(subject_id) BETWEEN 1 AND 128 AND subject_id NOT GLOB '*[^A-Za-z0-9._:-]*' AND subject_id NOT IN ('.','..') AND substr(subject_id,1,4)<>'svc:' AND substr(subject_id,1,3)<>'wr.'), state TEXT NOT NULL CHECK(state IN ('active','disabled','deleted')), generation INTEGER NOT NULL CHECK(generation>0), created_at_us INTEGER NOT NULL, updated_at_us INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS human_user_migration(version INTEGER PRIMARY KEY CHECK(version=1), completed_at_us INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS human_user_migration_report(subject_id TEXT PRIMARY KEY, outcome TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS human_user_sessions(session_id TEXT PRIMARY KEY, subject_id TEXT NOT NULL REFERENCES human_users(subject_id));
CREATE TABLE IF NOT EXISTS human_user_operations(request_id TEXT PRIMARY KEY, subject_id TEXT NOT NULL REFERENCES human_users(subject_id), actor TEXT NOT NULL, action TEXT NOT NULL CHECK(action IN ('create','disable','delete')), fingerprint TEXT NOT NULL, audit_id TEXT NOT NULL UNIQUE, summary TEXT NOT NULL, created_at_us INTEGER NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('cleanup','complete')), child_count INTEGER NOT NULL CHECK(child_count>=0));
CREATE TABLE IF NOT EXISTS human_user_delete_children(parent_request_id TEXT NOT NULL REFERENCES human_user_operations(request_id), tenant_id TEXT NOT NULL UNIQUE REFERENCES tenant_delete_journals(tenant_id), child_request_id TEXT NOT NULL UNIQUE, audit_id TEXT NOT NULL UNIQUE, PRIMARY KEY(parent_request_id,tenant_id));
CREATE TABLE IF NOT EXISTS human_user_events(event_id INTEGER PRIMARY KEY AUTOINCREMENT, subject_id TEXT NOT NULL REFERENCES human_users(subject_id), state TEXT NOT NULL, generation INTEGER NOT NULL, created_at_us INTEGER NOT NULL, UNIQUE(subject_id,generation));
CREATE TRIGGER IF NOT EXISTS human_user_created AFTER INSERT ON human_users BEGIN INSERT INTO human_user_events(subject_id,state,generation,created_at_us) VALUES(NEW.subject_id,NEW.state,NEW.generation,NEW.created_at_us); END;
CREATE TRIGGER IF NOT EXISTS human_user_changed AFTER UPDATE ON human_users BEGIN INSERT INTO human_user_events(subject_id,state,generation,created_at_us) VALUES(NEW.subject_id,NEW.state,NEW.generation,NEW.updated_at_us); END;
CREATE TRIGGER IF NOT EXISTS human_registered_role_memberships_INSERT BEFORE INSERT ON role_memberships WHEN substr(NEW.subject_id,1,4)<>'svc:' AND NOT EXISTS(SELECT 1 FROM human_users WHERE subject_id=NEW.subject_id AND state<>'deleted') BEGIN SELECT RAISE(ABORT,'subject_not_registered'); END;
CREATE TRIGGER IF NOT EXISTS human_registered_role_memberships_UPDATE BEFORE UPDATE ON role_memberships WHEN substr(NEW.subject_id,1,4)<>'svc:' AND NOT EXISTS(SELECT 1 FROM human_users WHERE subject_id=NEW.subject_id AND state<>'deleted') BEGIN SELECT RAISE(ABORT,'subject_not_registered'); END;
CREATE TRIGGER IF NOT EXISTS human_registered_direct_permissions_INSERT BEFORE INSERT ON direct_permissions WHEN substr(NEW.subject_id,1,4)<>'svc:' AND NOT EXISTS(SELECT 1 FROM human_users WHERE subject_id=NEW.subject_id AND state<>'deleted') BEGIN SELECT RAISE(ABORT,'subject_not_registered'); END;
CREATE TRIGGER IF NOT EXISTS human_registered_direct_permissions_UPDATE BEFORE UPDATE ON direct_permissions WHEN substr(NEW.subject_id,1,4)<>'svc:' AND NOT EXISTS(SELECT 1 FROM human_users WHERE subject_id=NEW.subject_id AND state<>'deleted') BEGIN SELECT RAISE(ABORT,'subject_not_registered'); END;
CREATE TRIGGER IF NOT EXISTS human_registered_permission_states_INSERT BEFORE INSERT ON permission_states WHEN substr(NEW.subject_id,1,4)<>'svc:' AND NOT EXISTS(SELECT 1 FROM human_users WHERE subject_id=NEW.subject_id AND state<>'deleted') BEGIN SELECT RAISE(ABORT,'subject_not_registered'); END;
CREATE TRIGGER IF NOT EXISTS human_registered_permission_states_UPDATE BEFORE UPDATE ON permission_states WHEN substr(NEW.subject_id,1,4)<>'svc:' AND NOT EXISTS(SELECT 1 FROM human_users WHERE subject_id=NEW.subject_id AND state<>'deleted') BEGIN SELECT RAISE(ABORT,'subject_not_registered'); END;
CREATE TRIGGER IF NOT EXISTS human_last_admin_role BEFORE DELETE ON role_memberships WHEN OLD.role_id='wr.system_admin' AND OLD.scope='__wr_default' AND EXISTS(SELECT 1 FROM human_users WHERE subject_id=OLD.subject_id AND state='active') AND NOT EXISTS(SELECT 1 FROM role_memberships r JOIN human_users u USING(subject_id) WHERE r.role_id='wr.system_admin' AND r.scope='__wr_default' AND u.state='active' AND r.subject_id<>OLD.subject_id) BEGIN SELECT RAISE(ABORT,'last_system_admin'); END;
CREATE TRIGGER IF NOT EXISTS human_last_admin_state BEFORE UPDATE OF state ON human_users WHEN OLD.state='active' AND NEW.state<>'active' AND EXISTS(SELECT 1 FROM role_memberships WHERE subject_id=OLD.subject_id AND role_id='wr.system_admin' AND scope='__wr_default') AND NOT EXISTS(SELECT 1 FROM role_memberships r JOIN human_users u USING(subject_id) WHERE r.role_id='wr.system_admin' AND r.scope='__wr_default' AND u.state='active' AND r.subject_id<>OLD.subject_id) BEGIN SELECT RAISE(ABORT,'last_system_admin'); END;
CREATE TRIGGER IF NOT EXISTS human_users_permanent BEFORE DELETE ON human_users BEGIN SELECT RAISE(ABORT,'human registry is permanent'); END;
CREATE TRIGGER IF NOT EXISTS human_users_no_reactivation BEFORE UPDATE ON human_users WHEN NEW.subject_id<>OLD.subject_id OR (OLD.state='deleted' AND NEW.state<>'deleted') OR (OLD.state='disabled' AND NEW.state='active') BEGIN SELECT RAISE(ABORT,'human lifecycle is monotone'); END;
CREATE TRIGGER IF NOT EXISTS human_active_totp_enrollments_INSERT BEFORE INSERT ON totp_enrollments WHEN  NOT EXISTS(SELECT 1 FROM human_users WHERE subject_id=NEW.subject_id AND state='active') BEGIN SELECT RAISE(ABORT,'subject_not_active'); END;
CREATE TRIGGER IF NOT EXISTS human_active_totp_enrollments_UPDATE BEFORE UPDATE ON totp_enrollments WHEN  NOT EXISTS(SELECT 1 FROM human_users WHERE subject_id=NEW.subject_id AND state='active') BEGIN SELECT RAISE(ABORT,'subject_not_active'); END;
CREATE TRIGGER IF NOT EXISTS human_active_tenants_INSERT BEFORE INSERT ON tenants WHEN NEW.owner_subject_id<>'wr.system' AND  NOT EXISTS(SELECT 1 FROM human_users WHERE subject_id=NEW.owner_subject_id AND state='active') BEGIN SELECT RAISE(ABORT,'subject_not_active'); END;
CREATE TRIGGER IF NOT EXISTS human_active_tenants_UPDATE BEFORE UPDATE ON tenants WHEN NEW.owner_subject_id<>OLD.owner_subject_id AND NEW.owner_subject_id<>'wr.system' AND  NOT EXISTS(SELECT 1 FROM human_users WHERE subject_id=NEW.owner_subject_id AND state='active') BEGIN SELECT RAISE(ABORT,'subject_not_active'); END;
CREATE TRIGGER IF NOT EXISTS human_user_events_no_UPDATE BEFORE UPDATE ON human_user_events BEGIN SELECT RAISE(ABORT,'human history is immutable'); END;
CREATE TRIGGER IF NOT EXISTS human_user_events_no_DELETE BEFORE DELETE ON human_user_events BEGIN SELECT RAISE(ABORT,'human history is immutable'); END;
CREATE TRIGGER IF NOT EXISTS human_user_delete_children_no_UPDATE BEFORE UPDATE ON human_user_delete_children BEGIN SELECT RAISE(ABORT,'human history is immutable'); END;
CREATE TRIGGER IF NOT EXISTS human_user_delete_children_no_DELETE BEFORE DELETE ON human_user_delete_children BEGIN SELECT RAISE(ABORT,'human history is immutable'); END;
CREATE TRIGGER IF NOT EXISTS human_user_migration_no_UPDATE BEFORE UPDATE ON human_user_migration BEGIN SELECT RAISE(ABORT,'human history is immutable'); END;
CREATE TRIGGER IF NOT EXISTS human_user_migration_no_DELETE BEFORE DELETE ON human_user_migration BEGIN SELECT RAISE(ABORT,'human history is immutable'); END;
CREATE TRIGGER IF NOT EXISTS human_user_migration_report_no_UPDATE BEFORE UPDATE ON human_user_migration_report BEGIN SELECT RAISE(ABORT,'human history is immutable'); END;
CREATE TRIGGER IF NOT EXISTS human_user_migration_report_no_DELETE BEFORE DELETE ON human_user_migration_report BEGIN SELECT RAISE(ABORT,'human history is immutable'); END;
CREATE TRIGGER IF NOT EXISTS human_operations_no_delete BEFORE DELETE ON human_user_operations BEGIN SELECT RAISE(ABORT,'human receipt is permanent'); END;
CREATE TRIGGER IF NOT EXISTS human_operations_immutable BEFORE UPDATE ON human_user_operations WHEN NEW.request_id<>OLD.request_id OR NEW.subject_id<>OLD.subject_id OR NEW.actor<>OLD.actor OR NEW.action<>OLD.action OR NEW.fingerprint<>OLD.fingerprint OR NEW.audit_id<>OLD.audit_id OR NEW.summary<>OLD.summary OR NEW.created_at_us<>OLD.created_at_us OR NEW.child_count<>OLD.child_count OR (OLD.phase='complete' AND NEW.phase<>'complete') BEGIN SELECT RAISE(ABORT,'human receipt is immutable'); END;
CREATE TRIGGER IF NOT EXISTS human_last_admin_role_update BEFORE UPDATE ON role_memberships WHEN OLD.role_id='wr.system_admin' AND OLD.scope='__wr_default' AND (NEW.subject_id<>OLD.subject_id OR NEW.role_id<>OLD.role_id OR NEW.scope<>OLD.scope) AND EXISTS(SELECT 1 FROM human_users WHERE subject_id=OLD.subject_id AND state='active') AND NOT EXISTS(SELECT 1 FROM role_memberships r JOIN human_users u USING(subject_id) WHERE r.role_id='wr.system_admin' AND r.scope='__wr_default' AND u.state='active' AND r.subject_id<>OLD.subject_id) BEGIN SELECT RAISE(ABORT,'last_system_admin'); END;
CREATE TRIGGER IF NOT EXISTS human_child_link_valid BEFORE INSERT ON human_user_delete_children WHEN NOT EXISTS(SELECT 1 FROM human_user_operations p JOIN tenant_delete_journals j ON j.tenant_id=NEW.tenant_id WHERE p.request_id=NEW.parent_request_id AND p.action='delete' AND p.phase='cleanup' AND p.actor=j.actor AND j.request_id=NEW.child_request_id AND j.audit_id=NEW.audit_id AND j.owner=p.subject_id) BEGIN SELECT RAISE(ABORT,'invalid user deletion child'); END;
-- Owner-issued data credentials (#1473).
CREATE TABLE IF NOT EXISTS data_credentials(credential_id TEXT NOT NULL PRIMARY KEY CHECK(typeof(credential_id)='text' AND length(credential_id)=31 AND substr(credential_id,1,4)='wdc_'),credential_format_version INTEGER NOT NULL CHECK(typeof(credential_format_version)='integer' AND credential_format_version=1),tenant_id TEXT NOT NULL CHECK(typeof(tenant_id)='text' AND tenant_id<>'__wr_default'),issuer_subject_id TEXT NOT NULL CHECK(typeof(issuer_subject_id)='text' AND length(issuer_subject_id) BETWEEN 1 AND 128),operations INTEGER NOT NULL CHECK(typeof(operations)='integer' AND operations BETWEEN 1 AND 31),graph_count INTEGER NOT NULL CHECK(typeof(graph_count)='integer' AND graph_count BETWEEN 0 AND 64),generation INTEGER NOT NULL CHECK(typeof(generation)='integer' AND generation>=1),state TEXT NOT NULL CHECK(state IN ('active','revoked')),verifier_version INTEGER NOT NULL CHECK(typeof(verifier_version)='integer' AND verifier_version=1),salt BLOB NOT NULL CHECK(typeof(salt)='blob' AND length(salt)=16),verifier BLOB NOT NULL CHECK(typeof(verifier)='blob' AND length(verifier)=32),request_id TEXT NOT NULL UNIQUE CHECK(typeof(request_id)='text' AND length(request_id) BETWEEN 1 AND 128),expires_in_us INTEGER NOT NULL CHECK(typeof(expires_in_us)='integer' AND expires_in_us>0),created_at_us INTEGER NOT NULL CHECK(typeof(created_at_us)='integer' AND created_at_us>0),updated_at_us INTEGER NOT NULL CHECK(typeof(updated_at_us)='integer' AND updated_at_us>=created_at_us),expires_at_us INTEGER NOT NULL CHECK(typeof(expires_at_us)='integer' AND expires_at_us>created_at_us),last_used_at_us INTEGER CHECK(last_used_at_us IS NULL OR (typeof(last_used_at_us)='integer' AND last_used_at_us>=created_at_us)),revoked_by TEXT CHECK(revoked_by IS NULL OR (typeof(revoked_by)='text' AND length(revoked_by) BETWEEN 1 AND 128)),revoked_at_us INTEGER CHECK(revoked_at_us IS NULL OR typeof(revoked_at_us)='integer'),revoked_reason TEXT CHECK(revoked_reason IS NULL OR revoked_reason IN ('revoked','rotated','ownership_transfer','issuer_disabled','issuer_deleted','tenant_deleted')),rotated_from_id TEXT UNIQUE,UNIQUE(credential_id,tenant_id),CHECK(rotated_from_id IS NULL OR rotated_from_id<>credential_id),CHECK((state='active' AND revoked_by IS NULL AND revoked_at_us IS NULL AND revoked_reason IS NULL) OR (state='revoked' AND revoked_by IS NOT NULL AND revoked_at_us IS NOT NULL AND revoked_reason IS NOT NULL AND revoked_at_us>=created_at_us)),FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,FOREIGN KEY(issuer_subject_id) REFERENCES human_users(subject_id) ON UPDATE RESTRICT ON DELETE RESTRICT,FOREIGN KEY(rotated_from_id,tenant_id) REFERENCES data_credentials(credential_id,tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT);
CREATE TABLE IF NOT EXISTS data_credential_graphs(credential_id TEXT NOT NULL,tenant_id TEXT NOT NULL,graph_id TEXT NOT NULL CHECK(typeof(graph_id)='text' AND length(graph_id) BETWEEN 1 AND 255),PRIMARY KEY(credential_id,graph_id),FOREIGN KEY(credential_id,tenant_id) REFERENCES data_credentials(credential_id,tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT);
CREATE TABLE IF NOT EXISTS data_credential_settings(slot INTEGER PRIMARY KEY CHECK(slot=1),max_expiry_us INTEGER NOT NULL CHECK(typeof(max_expiry_us)='integer' AND max_expiry_us BETWEEN 3600000000 AND 315360000000000),live_cap INTEGER NOT NULL CHECK(typeof(live_cap)='integer' AND live_cap BETWEEN 1 AND 1024),write_cap INTEGER NOT NULL CHECK(typeof(write_cap)='integer' AND write_cap BETWEEN 0 AND 1024),updated_by TEXT NOT NULL CHECK(typeof(updated_by)='text' AND length(updated_by) BETWEEN 1 AND 128),updated_at_us INTEGER NOT NULL CHECK(typeof(updated_at_us)='integer' AND updated_at_us>0),CHECK(write_cap<=live_cap));
CREATE INDEX IF NOT EXISTS idx_data_credentials_tenant_state_expiry ON data_credentials(tenant_id,state,expires_at_us);
CREATE INDEX IF NOT EXISTS idx_data_credentials_issuer_state ON data_credentials(issuer_subject_id,state);
CREATE TRIGGER IF NOT EXISTS trg_data_credentials_immutable BEFORE UPDATE ON data_credentials WHEN NEW.credential_id IS NOT OLD.credential_id OR NEW.credential_format_version IS NOT OLD.credential_format_version OR NEW.tenant_id IS NOT OLD.tenant_id OR NEW.issuer_subject_id IS NOT OLD.issuer_subject_id OR NEW.operations IS NOT OLD.operations OR NEW.graph_count IS NOT OLD.graph_count OR NEW.generation IS NOT OLD.generation OR NEW.verifier_version IS NOT OLD.verifier_version OR NEW.salt IS NOT OLD.salt OR NEW.verifier IS NOT OLD.verifier OR NEW.request_id IS NOT OLD.request_id OR NEW.expires_in_us IS NOT OLD.expires_in_us OR NEW.created_at_us IS NOT OLD.created_at_us OR NEW.expires_at_us IS NOT OLD.expires_at_us OR NEW.rotated_from_id IS NOT OLD.rotated_from_id OR (OLD.state='revoked' AND (NEW.state IS NOT OLD.state OR NEW.revoked_by IS NOT OLD.revoked_by OR NEW.revoked_at_us IS NOT OLD.revoked_at_us OR NEW.revoked_reason IS NOT OLD.revoked_reason)) OR (OLD.last_used_at_us IS NOT NULL AND (NEW.last_used_at_us IS NULL OR NEW.last_used_at_us<OLD.last_used_at_us)) BEGIN SELECT RAISE(ABORT,'data credential is immutable'); END;
CREATE TRIGGER IF NOT EXISTS trg_data_credentials_rotation BEFORE INSERT ON data_credentials WHEN NEW.rotated_from_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM data_credentials p WHERE p.credential_id=NEW.rotated_from_id AND p.tenant_id=NEW.tenant_id AND p.issuer_subject_id=NEW.issuer_subject_id AND p.operations=NEW.operations AND p.graph_count=NEW.graph_count AND p.expires_in_us=NEW.expires_in_us AND p.expires_at_us=NEW.expires_at_us AND NEW.generation=p.generation+1 AND p.state='revoked' AND p.revoked_reason='rotated') BEGIN SELECT RAISE(ABORT,'data credential rotation must keep its scope'); END;
CREATE TRIGGER IF NOT EXISTS trg_data_credential_graphs_no_update BEFORE UPDATE ON data_credential_graphs BEGIN SELECT RAISE(ABORT,'data credential scope is immutable'); END;
CREATE TRIGGER IF NOT EXISTS trg_data_credential_graphs_bounded BEFORE INSERT ON data_credential_graphs WHEN NOT EXISTS(SELECT 1 FROM data_credentials c WHERE c.credential_id=NEW.credential_id AND c.tenant_id=NEW.tenant_id AND c.graph_count>(SELECT count(*) FROM data_credential_graphs g WHERE g.credential_id=NEW.credential_id)) BEGIN SELECT RAISE(ABORT,'data credential scope is immutable'); END;
CREATE TRIGGER IF NOT EXISTS trg_data_credential_graphs_rotation BEFORE INSERT ON data_credential_graphs WHEN EXISTS(SELECT 1 FROM data_credentials c WHERE c.credential_id=NEW.credential_id AND c.rotated_from_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM data_credential_graphs p WHERE p.credential_id=c.rotated_from_id AND p.graph_id=NEW.graph_id)) BEGIN SELECT RAISE(ABORT,'data credential rotation must keep its scope'); END;
