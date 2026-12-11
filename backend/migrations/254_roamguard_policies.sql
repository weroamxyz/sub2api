-- Keep 253 immutable for installations that already applied its checksum.
CREATE TABLE IF NOT EXISTS guard_policies (id TEXT PRIMARY KEY, version INTEGER NOT NULL DEFAULT 1, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_by TEXT NOT NULL DEFAULT 'system', payload JSONB NOT NULL);
