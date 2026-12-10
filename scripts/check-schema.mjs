import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
const schema = await readFile(new URL('../prisma/schema.prisma', import.meta.url), 'utf8');
const sql = await readFile(new URL('../prisma/migrations/202612050001_initial/migration.sql', import.meta.url), 'utf8');
const bookingSql = await readFile(new URL('../prisma/migrations/202612060001_booking_requests/migration.sql', import.meta.url), 'utf8');
const credentialsSql = await readFile(new URL('../prisma/migrations/202612070003_tutor_credentials_guardian_contacts/migration.sql', import.meta.url), 'utf8');
const tutorSql = await readFile(new URL('../prisma/migrations/202612070002_tutor_dashboard/migration.sql', import.meta.url), 'utf8');
for (const model of ['User','Session','LearnerProfile','GuardianProfile','GuardianLearnerLink','TutorProfile','TutorApplication','TutorScopeApproval','AuditEvent','Booking','TutorLearnerAssignment','TutoringSession','TutorSessionLearner','LearnerGuardianContact','AssessmentAttempt']) assert.match(schema, new RegExp(`model ${model}\\s*\\{`), `Missing Prisma model ${model}`);
for (const table of ['users','sessions','learner_profiles','guardian_profiles','guardian_learner_links','tutor_profiles','tutor_applications','tutor_scope_approvals','audit_events']) assert.match(sql, new RegExp(`CREATE TABLE ${table}\\s*\\(`), `Missing SQL table ${table}`);
assert.match(sql, /UNIQUE\(tutor_id, curriculum, grade, subject\)/, 'Tutor approval must be unique per exact academic scope');
assert.match(sql, /guardian_learner_not_self/, 'Guardian cannot link to self');
assert.match(sql, /CHECK \(grade BETWEEN 10 AND 12\)/, 'Pilot grades must be constrained');
assert.match(sql, /token_hash CHAR\(64\) NOT NULL UNIQUE/, 'Only hashed session tokens should be stored');
console.log('Database schema package checks passed.');

assert.ok(bookingSql.includes('CREATE TABLE bookings'), 'Missing bookings table migration');
assert.ok(bookingSql.includes('ALTER TABLE bookings ENABLE ROW LEVEL SECURITY'), 'Booking records must have RLS enabled');
assert.ok(bookingSql.includes('TO anon, authenticated'), 'Browser roles must not access booking records');
assert.ok(bookingSql.includes('CREATE TYPE booking_status AS ENUM'), 'Booking status enum is required');
assert.ok(schema.includes('enum BookingStatus') && schema.includes('@@map("booking_status")'), 'Prisma booking status enum must map to SQL enum');
console.log('Booking schema checks passed.');

for (const table of ['tutor_learner_assignments','tutoring_sessions','tutoring_session_learners']) {
  assert.match(tutorSql, new RegExp(`CREATE TABLE ${table}\\s*\\(`), `Missing tutor dashboard table ${table}`);
  assert.ok(tutorSql.includes(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`), `RLS must be enabled for ${table}`);
}
assert.match(tutorSql, /SESSION_CAPACITY_REACHED/, 'A session must enforce its five-learner limit');
assert.match(tutorSql, /current_count >= 5/, 'Session capacity must be checked in PostgreSQL');
assert.match(tutorSql, /LEARNER_NOT_ASSIGNED_TO_TUTOR/, 'Only assigned learners may join a tutor session');
console.log('Tutor dashboard schema checks passed.');

assert.match(credentialsSql,/CREATE TABLE learner_guardian_contacts/, 'Missing learner guardian contacts table');
assert.match(credentialsSql,/ALTER TABLE learner_guardian_contacts ENABLE ROW LEVEL SECURITY/, 'Guardian contacts must have RLS enabled');
assert.match(credentialsSql,/cv_data BYTEA/, 'Tutor CV must be stored as binary data');
assert.ok(schema.includes('cvData Bytes?'), 'Prisma tutor profile must map CV bytes');
console.log('Tutor CV and guardian contact checks passed.');

const learningSql = await readFile(new URL('../prisma/migrations/202612100001_interactive_learning_assessments/migration.sql', import.meta.url), 'utf8');
assert.match(learningSql, /CREATE TABLE assessment_attempts/, 'Missing learner assessment attempts table');
assert.match(learningSql, /ALTER TABLE assessment_attempts ENABLE ROW LEVEL SECURITY/, 'Assessment attempts must have RLS enabled');
assert.match(learningSql, /TO anon, authenticated USING \(false\)/, 'Browser roles must not access assessment attempts directly');
assert.match(learningSql, /GRANT ALL ON assessment_attempts TO service_role/, 'Backend service role must manage assessment attempts');
assert.match(schema, /model AssessmentAttempt\\s*\\{/, 'Missing Prisma assessment attempt model');
console.log('Interactive learning and assessment schema checks passed.');
