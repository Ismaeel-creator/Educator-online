CREATE TYPE "UserRole" AS ENUM ('LEARNER','GUARDIAN','TUTOR','ADMIN');
CREATE TYPE "AccountStatus" AS ENUM ('ACTIVE','PENDING','SUSPENDED','CLOSED');
CREATE TYPE "Curriculum" AS ENUM ('CAPS','IEB');
CREATE TYPE "Subject" AS ENUM ('MATHEMATICS','LIFE_SCIENCES','PHYSICAL_SCIENCES');
CREATE TYPE "ApplicationStatus" AS ENUM ('SUBMITTED','UNDER_REVIEW','APPROVED','REJECTED','INFORMATION_REQUIRED');
CREATE TYPE "ScopeStatus" AS ENUM ('PENDING','APPROVED','REJECTED','SUSPENDED');
CREATE TYPE "GuardianLinkStatus" AS ENUM ('PENDING_VERIFICATION','ACTIVE','REVOKED');

CREATE TABLE users (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(), email VARCHAR(254) NOT NULL UNIQUE,
 display_name VARCHAR(100) NOT NULL, role "UserRole" NOT NULL,
 status "AccountStatus" NOT NULL DEFAULT 'ACTIVE', password_hash VARCHAR(255) NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE sessions (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(), user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 token_hash CHAR(64) NOT NULL UNIQUE, expires_at TIMESTAMPTZ NOT NULL, revoked_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX sessions_user_expiry_idx ON sessions(user_id, expires_at);
CREATE TABLE learner_profiles (
 user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 grade SMALLINT CHECK (grade BETWEEN 10 AND 12), curriculum "Curriculum",
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE guardian_profiles (
 user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE guardian_learner_links (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(), guardian_id UUID NOT NULL REFERENCES guardian_profiles(user_id) ON DELETE CASCADE,
 learner_id UUID NOT NULL REFERENCES learner_profiles(user_id) ON DELETE CASCADE,
 status "GuardianLinkStatus" NOT NULL DEFAULT 'PENDING_VERIFICATION', relationship VARCHAR(60) NOT NULL,
 verified_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 CONSTRAINT guardian_learner_not_self CHECK (guardian_id <> learner_id),
 CONSTRAINT guardian_learner_unique UNIQUE(guardian_id, learner_id)
);
CREATE INDEX guardian_links_learner_status_idx ON guardian_learner_links(learner_id, status);
CREATE TABLE tutor_profiles (
 user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 biography VARCHAR(2000), qualifications_submitted BOOLEAN NOT NULL DEFAULT false,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE tutor_applications (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tutor_id UUID NOT NULL REFERENCES tutor_profiles(user_id) ON DELETE CASCADE,
 status "ApplicationStatus" NOT NULL DEFAULT 'SUBMITTED', submitted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 decided_at TIMESTAMPTZ, decision_reason VARCHAR(1000)
);
CREATE INDEX tutor_applications_status_date_idx ON tutor_applications(status, submitted_at);
CREATE TABLE tutor_scope_approvals (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tutor_id UUID NOT NULL REFERENCES tutor_profiles(user_id) ON DELETE CASCADE,
 application_id UUID REFERENCES tutor_applications(id) ON DELETE SET NULL,
 curriculum "Curriculum" NOT NULL, grade SMALLINT NOT NULL CHECK (grade BETWEEN 10 AND 12),
 subject "Subject" NOT NULL, status "ScopeStatus" NOT NULL DEFAULT 'PENDING',
 decided_at TIMESTAMPTZ, decision_reason VARCHAR(1000),
 CONSTRAINT tutor_scope_unique UNIQUE(tutor_id, curriculum, grade, subject)
);
CREATE INDEX tutor_scope_discovery_idx ON tutor_scope_approvals(curriculum, grade, subject, status);
CREATE TABLE audit_events (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(), actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
 action VARCHAR(100) NOT NULL, entity_type VARCHAR(100) NOT NULL, entity_id VARCHAR(100),
 details JSONB NOT NULL DEFAULT '{}'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX audit_entity_date_idx ON audit_events(entity_type, entity_id, created_at);
CREATE INDEX audit_actor_date_idx ON audit_events(actor_id, created_at);
