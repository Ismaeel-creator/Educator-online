-- Run ONCE in Supabase > SQL Editor, AFTER `npm run db:migrate`.
-- Supabase exposes every public-schema table through its Data API. Without RLS,
-- anyone holding your public anon key could read users (incl. password hashes).
-- With RLS on and no policies, the Data API gets nothing; your API still works
-- because it connects as the `postgres` role, which bypasses RLS.
ALTER TABLE users                  ENABLE ROW LEVEL SECURITY;
ALTER TABLE sessions               ENABLE ROW LEVEL SECURITY;
ALTER TABLE learner_profiles       ENABLE ROW LEVEL SECURITY;
ALTER TABLE guardian_profiles      ENABLE ROW LEVEL SECURITY;
ALTER TABLE guardian_learner_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE tutor_profiles         ENABLE ROW LEVEL SECURITY;
ALTER TABLE tutor_applications     ENABLE ROW LEVEL SECURITY;
ALTER TABLE tutor_scope_approvals  ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events           ENABLE ROW LEVEL SECURITY;
ALTER TABLE schema_migrations      ENABLE ROW LEVEL SECURITY;
