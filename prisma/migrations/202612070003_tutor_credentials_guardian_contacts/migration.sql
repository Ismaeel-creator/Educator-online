ALTER TABLE tutor_profiles
  ADD COLUMN cv_file_name VARCHAR(180),
  ADD COLUMN cv_mime_type VARCHAR(120),
  ADD COLUMN cv_data BYTEA;

CREATE TABLE learner_guardian_contacts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  learner_id UUID NOT NULL REFERENCES learner_profiles(user_id) ON DELETE CASCADE,
  guardian_name VARCHAR(100) NOT NULL,
  guardian_email VARCHAR(254) NOT NULL,
  relationship VARCHAR(60) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT learner_guardian_contact_unique UNIQUE(learner_id, guardian_email),
  CONSTRAINT learner_guardian_contact_email_check CHECK (guardian_email ~* '^[^[:space:]@]+@[^[:space:]@]+\\.[^[:space:]@]+$')
);
CREATE INDEX learner_guardian_contacts_learner_idx ON learner_guardian_contacts(learner_id, created_at);

ALTER TABLE tutor_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE learner_guardian_contacts ENABLE ROW LEVEL SECURITY;
CREATE POLICY tutor_profiles_no_browser_cv_access ON tutor_profiles FOR ALL TO anon, authenticated USING (false) WITH CHECK (false);
CREATE POLICY learner_guardian_contacts_no_browser_access ON learner_guardian_contacts FOR ALL TO anon, authenticated USING (false) WITH CHECK (false);
GRANT ALL ON learner_guardian_contacts TO service_role;
GRANT ALL ON tutor_profiles TO service_role;