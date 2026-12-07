CREATE TABLE password_reset_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash CHAR(64) NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX password_reset_tokens_user_expiry_idx
  ON password_reset_tokens(user_id, expires_at);

ALTER TABLE password_reset_tokens ENABLE ROW LEVEL SECURITY;

CREATE POLICY password_reset_tokens_no_browser_access
  ON password_reset_tokens
  FOR ALL TO anon, authenticated
  USING (false)
  WITH CHECK (false);

GRANT ALL ON TABLE password_reset_tokens TO service_role;
