# EduTutor Online v7.02 — Learner, guardian and tutor workflows

This release adds an optional PostgreSQL runtime adapter while retaining the JSON development mode for local API regression tests. Set `DATABASE_URL` to activate PostgreSQL mode. When unset, the existing JSON development store remains active.

## Requirements
- Node.js 22+
- PostgreSQL 15+ (PostgreSQL 16 recommended)
- npm install (installs the `pg` driver)
- Docker Compose is optional for local PostgreSQL

## Install and run the API
```bash
npm install
cp .env.example .env
# Keep DATABASE_URL empty for JSON development mode, or set it for PostgreSQL mode.
npm test
npm start
```

## Start local PostgreSQL
```bash
npm run db:up
```
The local Compose password is for development only. Never use it in a shared or production environment.

## Apply database migration
```bash
# Set DATABASE_URL in your environment first.
npm run db:migrate
```
The migration runner creates a `schema_migrations` ledger, applies the initial migration once, and wraps the operation in a transaction. The initial migration is intended for an empty database. Back up and review before any non-development use.

## PostgreSQL-backed endpoints in v7.02
- `GET /ready` checks the database connection.
- `POST /v1/auth/register` creates a user and role-specific profile in one transaction.
- `POST /v1/auth/login` verifies scrypt password hashes and creates a hashed-token session.
- `GET /v1/auth/me` validates a live database session.
- `POST /v1/auth/logout` revokes the session.
- `POST /v1/tutor-applications` creates a pending tutor identity, application and exact requested curriculum/grade/subject scopes in one transaction.
- Admin tutor-application queue, decisions and audit retrieval use PostgreSQL when the database mode is enabled.
- `GET/PUT /v1/learner/profile` reads and updates grade 10–12 and CAPS/IEB pathway.
- `GET/PUT /v1/tutor/profile` reads and updates tutor biography; qualification status cannot be self-approved.
- `GET /v1/guardian/profile` reads the guardian profile.
- `POST /v1/guardian/learners` requests a guardian–learner link by learner email; the request remains pending.
- `GET /v1/guardian/learners` and `GET /v1/learner/guardians` show relationship status to the respective account holders.
- `GET /v1/admin/guardian-links` lists link requests for administrator review.
- `POST /v1/admin/guardian-links/:id/verify` activates or revokes a relationship; verification is audited.
- `GET /v1/tutor/approved-scopes` returns only explicitly approved curriculum/grade/subject scopes.
- Approving a tutor application activates its pending account and approves only the scopes attached to that application.

The curriculum and subject catalogues remain served by the existing API. CAPS and IEB are separate values. A decision is applied only to the specific requested scopes on that application.

## Important limitations in this release
- The PostgreSQL runtime path has not been exercised against a live PostgreSQL server in this build environment. Automated tests exercise the JSON API plus mocked PostgreSQL route/repository behavior; they do not prove live database compatibility.
- Tutor qualification document upload, independent identity/reference checks, guardian consent evidence and learner-side acceptance are not implemented yet. The administrator verification endpoint is a controlled pilot workflow, not proof of legal guardianship.
- Tutor applications created through the public application endpoint create a pending, non-login tutor identity. Approval activates the identity record, but a secure applicant-to-user claiming/password setup flow is still required before launch.
- The static `ADMIN_TOKEN` is development-only. Replace it with proper administrator accounts, MFA, granular permissions and audit controls before any public pilot.
- This is not production-ready. Do not collect real child data or open public registration until independent security, POPIA, guardian-consent, safeguarding, accessibility, backup/restore and legal reviews are complete.
