CREATE TABLE assessment_attempts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  learner_id UUID NOT NULL REFERENCES learner_profiles(user_id) ON DELETE CASCADE,
  curriculum "Curriculum" NOT NULL,
  grade SMALLINT NOT NULL CHECK (grade BETWEEN 10 AND 12),
  subject "Subject" NOT NULL,
  topic_slug VARCHAR(120) NOT NULL,
  assessment_level VARCHAR(24) NOT NULL DEFAULT 'KNOWLEDGE_CHECKPOINT'
    CHECK (assessment_level IN ('KNOWLEDGE_CHECKPOINT','BASIC','INTERMEDIATE','ADVANCED')),
  answers JSONB NOT NULL DEFAULT '{}'::jsonb,
  score SMALLINT NOT NULL CHECK (score >= 0),
  max_score SMALLINT NOT NULL CHECK (max_score > 0 AND score <= max_score),
  submitted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  tutor_feedback VARCHAR(2000),
  marked_by UUID REFERENCES users(id) ON DELETE SET NULL,
  marked_at TIMESTAMPTZ,
  CONSTRAINT assessment_attempts_answers_object CHECK (jsonb_typeof(answers) = 'object')
);
CREATE INDEX assessment_attempts_learner_submitted_idx ON assessment_attempts(learner_id, submitted_at DESC);
CREATE INDEX assessment_attempts_topic_idx ON assessment_attempts(curriculum, grade, subject, topic_slug);
ALTER TABLE assessment_attempts ENABLE ROW LEVEL SECURITY;
CREATE POLICY assessment_attempts_no_browser_access ON assessment_attempts
  FOR ALL TO anon, authenticated USING (false) WITH CHECK (false);
GRANT ALL ON assessment_attempts TO service_role;
