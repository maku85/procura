-- tool_call_intent: written before an allowed call is forwarded, so a call whose outcome row is lost
-- (the gateway or Postgres failing mid-call) still leaves a trace. See ADR 0003.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_event_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_event_type_check
  CHECK (event_type IN ('tool_call', 'tool_call_intent', 'policy_reload', 'quota_alert'));
