-- Set when the AI analyst proposed the action: its reason, confidence, cited events and the model
-- that wrote it. NULL means a person wrote the request. It is context for the approver, not evidence.
ALTER TABLE response_actions ADD COLUMN ai_proposal jsonb NULL;
