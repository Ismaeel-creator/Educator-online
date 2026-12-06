import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

let child, base, dir;
const token = 'test-admin-secret';
async function waitForServer() {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${base}/health`); if (r.ok) return; } catch {}
    await new Promise(r => setTimeout(r, 100));
  }
  throw new Error('Server did not start');
}
test.before(async () => {
  dir = await mkdtemp(join(tmpdir(), 'edututor-test-'));
  const port = 18000 + Math.floor(Math.random() * 1000);
  base = `http://127.0.0.1:${port}`;
  child = spawn(process.execPath, ['src/server.js'], { cwd: process.cwd(), env: { ...process.env, PORT: String(port), DATA_FILE: join(dir, 'store.json'), ADMIN_TOKEN: token, NODE_ENV: 'development' }, stdio: 'ignore' });
  await waitForServer();
});
test.after(async () => { child?.kill(); if (dir) await rm(dir, { recursive: true, force: true }); });

test('health and readiness endpoints respond', async () => {
  assert.equal((await (await fetch(`${base}/health`)).json()).status, 'ok');
  assert.equal((await (await fetch(`${base}/ready`)).json()).status, 'ready');
});
test('academic catalogue exposes 18 separate CAPS/IEB scopes', async () => {
  const data = await (await fetch(`${base}/v1/academic-scopes`)).json();
  assert.equal(data.total, 18);
  assert.ok(data.items.some(x => x.curriculum === 'CAPS' && x.grade === 12 && x.subject === 'MATHEMATICS'));
  assert.ok(data.items.some(x => x.curriculum === 'IEB' && x.grade === 12 && x.subject === 'MATHEMATICS'));
});
test('tutor application validates and persists requested scope', async () => {
  const r = await fetch(`${base}/v1/tutor-applications`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ displayName: 'Sample Tutor', email: 'tutor@example.test', requestedScopes: [{ curriculum: 'IEB', grade: 12, subject: 'MATHEMATICS' }] }) });
  assert.equal(r.status, 201);
  const data = await r.json();
  assert.equal(data.application.status, 'SUBMITTED');
  assert.equal(data.application.requestedScopes[0].curriculum, 'IEB');
});
test('invalid curriculum scope is rejected', async () => {
  const r = await fetch(`${base}/v1/tutor-applications`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ displayName: 'Sample Tutor', email: 'tutor@example.test', requestedScopes: [{ curriculum: 'CAMBRIDGE', grade: 12, subject: 'MATHEMATICS' }] }) });
  assert.equal(r.status, 400);
});
test('admin queue is protected', async () => {
  assert.equal((await fetch(`${base}/v1/admin/tutor-applications`)).status, 401);
});
test('admin can review and decide an application with audit trail', async () => {
  const created = await (await fetch(`${base}/v1/tutor-applications`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ displayName: 'Review Tutor', email: 'review@example.test', requestedScopes: [{ curriculum: 'CAPS', grade: 11, subject: 'LIFE_SCIENCES' }] }) })).json();
  const r = await fetch(`${base}/v1/admin/tutor-applications/${created.application.id}/decision`, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify({ status: 'INFORMATION_REQUIRED', reason: 'Please provide qualification evidence.' }) });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).application.status, 'INFORMATION_REQUIRED');
  const audit = await (await fetch(`${base}/v1/admin/audit`, { headers: { authorization: `Bearer ${token}` } })).json();
  assert.ok(audit.items.some(x => x.action === 'TUTOR_APPLICATION_DECISION'));
});
test('decision requires an explanation', async () => {
  const created = await (await fetch(`${base}/v1/tutor-applications`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ displayName: 'Another Tutor', email: 'another@example.test', requestedScopes: [{ curriculum: 'CAPS', grade: 10, subject: 'MATHEMATICS' }] }) })).json();
  const r = await fetch(`${base}/v1/admin/tutor-applications/${created.application.id}/decision`, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify({ status: 'APPROVED', reason: 'ok' }) });
  assert.equal(r.status, 400);
});

test('registration creates a learner account without exposing password material', async () => {
  const r = await fetch(`${base}/v1/auth/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ displayName: 'Learner One', email: 'learner@example.test', password: 'Correct-Horse-42!', role: 'LEARNER' }) });
  assert.equal(r.status, 201);
  const data = await r.json();
  assert.equal(data.user.role, 'LEARNER');
  assert.equal(data.user.email, 'learner@example.test');
  assert.equal('passwordHash' in data.user, false);
  assert.equal('salt' in data.user, false);
});
test('registration rejects weak passwords and duplicate email addresses', async () => {
  const weak = await fetch(`${base}/v1/auth/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ displayName: 'Weak User', email: 'weak@example.test', password: 'short', role: 'LEARNER' }) });
  assert.equal(weak.status, 400);
  const duplicate = await fetch(`${base}/v1/auth/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ displayName: 'Learner Again', email: 'learner@example.test', password: 'Correct-Horse-42!', role: 'LEARNER' }) });
  assert.equal(duplicate.status, 409);
});
test('login issues a bearer session and me endpoint returns current account', async () => {
  const r = await fetch(`${base}/v1/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'learner@example.test', password: 'Correct-Horse-42!' }) });
  assert.equal(r.status, 200);
  const data = await r.json();
  assert.equal(data.tokenType, 'Bearer');
  const me = await fetch(`${base}/v1/auth/me`, { headers: { authorization: `Bearer ${data.token}` } });
  assert.equal(me.status, 200);
  assert.equal((await me.json()).user.id, data.user.id);
});
test('role-protected learner profile permits learner and rejects other roles', async () => {
  const login = await (await fetch(`${base}/v1/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'learner@example.test', password: 'Correct-Horse-42!' }) })).json();
  const saved = await fetch(`${base}/v1/learner/profile`, { method: 'PUT', headers: { authorization: `Bearer ${login.token}`, 'content-type': 'application/json' }, body: JSON.stringify({ grade: 12, curriculum: 'IEB' }) });
  assert.equal(saved.status, 200);
  assert.deepEqual((await saved.json()).profile, { grade: 12, curriculum: 'IEB' });
  const denied = await fetch(`${base}/v1/tutor/profile`, { headers: { authorization: `Bearer ${login.token}` } });
  assert.equal(denied.status, 403);
});
test('logout revokes the session and subsequent requests are unauthenticated', async () => {
  const login = await (await fetch(`${base}/v1/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'learner@example.test', password: 'Correct-Horse-42!' }) })).json();
  const headers = { authorization: `Bearer ${login.token}` };
  assert.equal((await fetch(`${base}/v1/auth/logout`, { method: 'POST', headers })).status, 200);
  assert.equal((await fetch(`${base}/v1/auth/me`, { headers })).status, 401);
});
test('administrator account cannot be self-registered', async () => {
  const r = await fetch(`${base}/v1/auth/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ displayName: 'Intruder', email: 'admin@example.test', password: 'Correct-Horse-42!', role: 'ADMIN' }) });
  assert.equal(r.status, 400);
});


test('booking requests are saved as pending and only administrators can review them', async () => {
  const preferredDate = new Date(Date.now() + 5 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const submitted = await fetch(`${base}/v1/bookings`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      learnerName: 'Booking Learner',
      learnerEmail: 'booking@example.test',
      learnerPhone: '+27821234567',
      curriculum: 'CAPS',
      grade: '11',
      subject: 'MATHEMATICS',
      preferredDate,
      preferredTime: '14:30',
      message: 'Algebra revision'
    })
  });
  assert.equal(submitted.status, 201);
  const created = await submitted.json();
  assert.equal(created.booking.status, 'PENDING');
  assert.equal(created.emailStatus, 'UNCONFIGURED');
  assert.equal((await fetch(`${base}/v1/admin/bookings`)).status, 401);

  const queue = await fetch(`${base}/v1/admin/bookings`, { headers: { authorization: `Bearer ${token}` } });
  assert.equal(queue.status, 200);
  assert.ok((await queue.json()).items.some(item => item.id === created.booking.id));

  const decision = await fetch(`${base}/v1/admin/bookings/${created.booking.id}/status`, {
    method: 'PATCH',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ status: 'APPROVED', note: 'Confirmed by educator.' })
  });
  assert.equal(decision.status, 200);
  assert.equal((await decision.json()).booking.status, 'APPROVED');
});

test('booking endpoint rejects impossible calendar dates', async () => {
  const response = await fetch(`${base}/v1/bookings`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      learnerName: 'Invalid Date',
      learnerEmail: 'invalid-date@example.test',
      learnerPhone: '+27821234567',
      curriculum: 'IEB',
      grade: 12,
      subject: 'PHYSICAL_SCIENCES',
      preferredDate: '2027-02-31',
      preferredTime: '10:00',
      message: ''
    })
  });
  assert.equal(response.status, 400);
});
