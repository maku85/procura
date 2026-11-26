-- Append-only audit log with a hash chain (see src/audit/chain.ts for the hash format).
CREATE TABLE audit_events (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at     timestamptz NOT NULL,
  event_type      text NOT NULL CHECK (event_type IN ('tool_call', 'policy_reload', 'quota_alert')),
  trace_id        text,
  request_id      text,
  agent_id        text,
  user_id         text,
  user_name       text,
  token_id        text,
  upstream        text,
  tool            text,
  decision        text CHECK (decision IN ('allow', 'deny', 'error')),
  policy_rule_id  text,
  policy_version  text,
  reason          text,
  input_redacted  jsonb,
  input_hash      text,
  output_redacted jsonb,
  outcome         text CHECK (outcome IN ('success', 'error')),
  error_code      text,
  latency_ms      integer,
  quota_remaining integer,
  prev_hash       text NOT NULL,
  row_hash        text NOT NULL UNIQUE
);

CREATE INDEX audit_events_agent_user_time ON audit_events (agent_id, user_id, occurred_at);
CREATE INDEX audit_events_time ON audit_events (occurred_at);

-- Belt and braces: even the owner cannot UPDATE, DELETE or TRUNCATE without first dropping these triggers
-- (and anything done that way breaks the hash chain).
CREATE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only';
END $$;
CREATE TRIGGER audit_events_no_update_delete BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();

-- Least privilege: the gateway may only append (and read the chain head); the auditor may only read.
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'procura_gateway') THEN CREATE ROLE procura_gateway LOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'procura_auditor') THEN CREATE ROLE procura_auditor LOGIN; END IF;
END $$;
REVOKE ALL ON audit_events FROM PUBLIC;
GRANT SELECT, INSERT ON audit_events TO procura_gateway;
GRANT SELECT ON audit_events TO procura_auditor;
