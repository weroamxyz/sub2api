-- Old controls did not persist a platform. Recover only from their source
-- event, never infer another provider or turn an unknown control global.
UPDATE guard_denies c SET payload = jsonb_set(c.payload, '{platform}', to_jsonb(e.platform))
FROM guard_events e
WHERE (c.payload->>'platform' IS NULL OR c.payload->>'platform' = '')
  AND c.payload->>'source_event_id' = e.event_id
  AND e.platform IN ('anthropic','openai','antigravity');
UPDATE guard_taints c SET payload = jsonb_set(c.payload, '{platform}', to_jsonb(e.platform))
FROM guard_events e
WHERE (c.payload->>'platform' IS NULL OR c.payload->>'platform' = '')
  AND c.payload->>'source_event_id' = e.event_id
  AND e.platform IN ('anthropic','openai','antigravity');
