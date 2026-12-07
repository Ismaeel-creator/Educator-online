CREATE TABLE tutor_learner_assignments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tutor_id UUID NOT NULL REFERENCES tutor_profiles(user_id) ON DELETE CASCADE,
  learner_id UUID NOT NULL REFERENCES learner_profiles(user_id) ON DELETE CASCADE,
  assigned_by UUID NOT NULL REFERENCES users(id),
  active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT tutor_learner_assignment_unique UNIQUE(tutor_id, learner_id)
);
CREATE INDEX tutor_assignments_tutor_idx ON tutor_learner_assignments(tutor_id, active);
CREATE INDEX tutor_assignments_learner_idx ON tutor_learner_assignments(learner_id, active);

CREATE TABLE tutoring_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tutor_id UUID NOT NULL REFERENCES tutor_profiles(user_id) ON DELETE CASCADE,
  title VARCHAR(160) NOT NULL,
  starts_at TIMESTAMPTZ NOT NULL,
  ends_at TIMESTAMPTZ,
  teams_url TEXT,
  status VARCHAR(20) NOT NULL DEFAULT 'SCHEDULED' CHECK (status IN ('SCHEDULED','COMPLETED','CANCELLED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (ends_at IS NULL OR ends_at > starts_at),
  CHECK (teams_url IS NULL OR teams_url ~* '^https://')
);
CREATE INDEX tutoring_sessions_tutor_date_idx ON tutoring_sessions(tutor_id, starts_at);

CREATE TABLE tutoring_session_learners (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id UUID NOT NULL REFERENCES tutoring_sessions(id) ON DELETE CASCADE,
  learner_id UUID NOT NULL REFERENCES learner_profiles(user_id) ON DELETE CASCADE,
  attendance_status VARCHAR(12) NOT NULL DEFAULT 'PENDING' CHECK (attendance_status IN ('PENDING','PRESENT','ABSENT')),
  attendance_marked_at TIMESTAMPTZ,
  attendance_marked_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT tutoring_session_learner_unique UNIQUE(session_id, learner_id)
);
CREATE INDEX tutoring_session_learners_learner_idx ON tutoring_session_learners(learner_id);

CREATE OR REPLACE FUNCTION enforce_tutoring_session_capacity()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  current_count integer;
  session_tutor uuid;
BEGIN
  SELECT tutor_id INTO session_tutor FROM tutoring_sessions WHERE id = NEW.session_id FOR UPDATE;
  IF session_tutor IS NULL THEN RAISE EXCEPTION 'SESSION_NOT_FOUND'; END IF;
  IF NOT EXISTS (
    SELECT 1 FROM tutor_learner_assignments
    WHERE tutor_id = session_tutor AND learner_id = NEW.learner_id AND active = true
  ) THEN RAISE EXCEPTION 'LEARNER_NOT_ASSIGNED_TO_TUTOR'; END IF;
  SELECT count(*) INTO current_count FROM tutoring_session_learners WHERE session_id = NEW.session_id;
  IF current_count >= 5 THEN RAISE EXCEPTION 'SESSION_CAPACITY_REACHED'; END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER tutoring_session_capacity_guard
BEFORE INSERT ON tutoring_session_learners
FOR EACH ROW EXECUTE FUNCTION enforce_tutoring_session_capacity();

ALTER TABLE tutor_learner_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE tutoring_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tutoring_session_learners ENABLE ROW LEVEL SECURITY;
CREATE POLICY tutor_assignments_no_browser_access ON tutor_learner_assignments FOR ALL TO anon, authenticated USING (false) WITH CHECK (false);
CREATE POLICY tutoring_sessions_no_browser_access ON tutoring_sessions FOR ALL TO anon, authenticated USING (false) WITH CHECK (false);
CREATE POLICY tutoring_session_learners_no_browser_access ON tutoring_session_learners FOR ALL TO anon, authenticated USING (false) WITH CHECK (false);
GRANT ALL ON tutor_learner_assignments, tutoring_sessions, tutoring_session_learners TO service_role;
