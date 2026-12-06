import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
const schema = await readFile(new URL('../prisma/schema.prisma', import.meta.url), 'utf8');
const sql = await readFile(new URL('../prisma/migrations/202612050001_initial/migration.sql', import.meta.url), 'utf8');
const bookingSql = await readFile(new URL('../prisma/migrations/202612060001_booking_requests/migration.sql', import.meta.url), 'utf8');
for (const model of ['User','Session','LearnerProfile','GuardianProfile','GuardianLearnerLink','TutorProfile','TutorApplication','TutorScopeApproval','AuditEvent','Booking']) assert.match(schema, new RegExp(`model ${model}\\s*\\{`), `Missing Prisma model ${model}`);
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
