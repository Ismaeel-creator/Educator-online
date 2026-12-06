import http from 'node:http';
import { randomUUID, randomBytes, createHash, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { readFile, writeFile, mkdir, rename } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { createPool } from './db/pool.js';
import { handleDatabaseRequest } from './db/handler.js';

const scrypt = promisify(scryptCallback);
const PORT = Number(process.env.PORT || 8080);
const DATA_FILE = resolve(process.env.DATA_FILE || './data/pilot-store.json');
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'local-development-only-change-me';
const SESSION_HOURS = Number(process.env.SESSION_HOURS || 12);
const ON_VERCEL = Boolean(process.env.VERCEL);
if (ON_VERCEL && !process.env.DATABASE_URL) throw new Error('DATABASE_URL is required on Vercel (the JSON store needs a writable disk)');
if (ON_VERCEL && ADMIN_TOKEN === 'local-development-only-change-me') throw new Error('Set ADMIN_TOKEN in Vercel environment variables');
const databasePool = process.env.DATABASE_URL ? await createPool() : null;
const allowedOrigins = (process.env.CORS_ORIGINS || 'http://localhost:3000').split(',').map(s => s.trim());
const curricula = ['CAPS', 'IEB'];
const grades = [10, 11, 12];
const subjects = ['MATHEMATICS', 'LIFE_SCIENCES', 'PHYSICAL_SCIENCES'];
const roles = ['LEARNER', 'GUARDIAN', 'TUTOR'];

async function loadStore() {
  try {
    const loaded = JSON.parse(await readFile(DATA_FILE, 'utf8'));
    return { applications: [], audit: [], users: [], sessions: [], ...loaded };
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
    return { applications: [], audit: [], users: [], sessions: [] };
  }
}
let store = await loadStore();
let writeQueue = Promise.resolve();
function persist() {
  writeQueue = writeQueue.then(async () => {
    await mkdir(dirname(DATA_FILE), { recursive: true });
    const tmp = `${DATA_FILE}.tmp`;
    await writeFile(tmp, JSON.stringify(store, null, 2), { mode: 0o600 });
    await rename(tmp, DATA_FILE);
  });
  return writeQueue;
}
function send(res, status, payload) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY' });
  res.end(JSON.stringify(payload));
}
async function body(req) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 32_000) throw Object.assign(new Error('Request body too large'), { status: 413 });
  }
  if (!raw) return {};
  try { return JSON.parse(raw); } catch { throw Object.assign(new Error('Invalid JSON'), { status: 400 }); }
}
function digest(token) { return createHash('sha256').update(token).digest('hex'); }
function safeEqual(a, b) {
  const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  return aa.length === bb.length && timingSafeEqual(aa, bb);
}
function admin(req) { return safeEqual(req.headers.authorization || '', `Bearer ${ADMIN_TOKEN}`); }
function audit(action, actor, entityId, details = {}) {
  store.audit.push({ id: randomUUID(), action, actor, entityId, details, at: new Date().toISOString() });
}
async function authenticate(req) {
  const match = (req.headers.authorization || '').match(/^Bearer ([A-Za-z0-9_-]{40,})$/);
  if (!match) return null;
  const tokenHash = digest(match[1]);
  const session = store.sessions.find(s => safeEqual(s.tokenHash, tokenHash) && Date.parse(s.expiresAt) > Date.now());
  if (!session) return null;
  const user = store.users.find(u => u.id === session.userId && u.status === 'ACTIVE');
  return user ? { user, session } : null;
}
function publicUser(user) {
  return { id: user.id, email: user.email, displayName: user.displayName, role: user.role, status: user.status, createdAt: user.createdAt };
}
function requireRole(auth, allowed) { return Boolean(auth && allowed.includes(auth.user.role)); }

const server = http.createServer(async (req, res) => {
  const origin = req.headers.origin;
  if (origin && allowedOrigins.includes(origin)) res.setHeader('access-control-allow-origin', origin);
  res.setHeader('vary', 'Origin');
  res.setHeader('access-control-allow-methods', 'GET,POST,PATCH,OPTIONS');
  res.setHeader('access-control-allow-headers', 'content-type,authorization');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  try {
    if (req.method === 'GET' && url.pathname === '/health') return send(res, 200, { status: 'ok', service: 'edututor-pilot-api', version: '7.02.0' });
    if (databasePool) { const handled = await handleDatabaseRequest({ pool: databasePool, req, res, url, send, body, adminToken: ADMIN_TOKEN, sessionHours: SESSION_HOURS }); if (handled !== null) return; }
    if (req.method === 'GET' && url.pathname === '/ready') return send(res, 200, { status: 'ready', storage: 'json-development-store' });
    if (req.method === 'GET' && url.pathname === '/v1/curricula') return send(res, 200, { items: curricula });
    if (req.method === 'GET' && url.pathname === '/v1/subjects') return send(res, 200, { items: subjects });
    if (req.method === 'GET' && url.pathname === '/v1/academic-scopes') {
      const items = curricula.flatMap(curriculum => grades.flatMap(grade => subjects.map(subject => ({ curriculum, grade, subject }))));
      return send(res, 200, { items, total: items.length });
    }

    if (req.method === 'POST' && url.pathname === '/v1/auth/register') {
      const input = await body(req);
      const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
      const displayName = typeof input.displayName === 'string' ? input.displayName.trim() : '';
      if (!/^\S+@\S+\.\S+$/.test(email) || email.length > 254 || displayName.length < 2 || displayName.length > 100 || typeof input.password !== 'string' || input.password.length < 12 || input.password.length > 128 || !roles.includes(input.role)) {
        return send(res, 400, { error: 'VALIDATION_ERROR', message: 'Provide a valid email, display name, a 12–128 character password and an allowed role.' });
      }
      if (store.users.some(u => u.email === email)) return send(res, 409, { error: 'EMAIL_ALREADY_REGISTERED' });
      const salt = randomBytes(16).toString('hex');
      const passwordHash = (await scrypt(input.password, salt, 64)).toString('hex');
      const user = { id: randomUUID(), email, displayName, role: input.role, status: 'ACTIVE', salt, passwordHash, createdAt: new Date().toISOString() };
      store.users.push(user);
      audit('USER_REGISTERED', user.id, user.id, { role: user.role });
      await persist();
      return send(res, 201, { user: publicUser(user) });
    }

    if (req.method === 'POST' && url.pathname === '/v1/auth/login') {
      const input = await body(req);
      const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
      const user = store.users.find(u => u.email === email && u.status === 'ACTIVE');
      if (!user || typeof input.password !== 'string') return send(res, 401, { error: 'INVALID_CREDENTIALS' });
      const candidate = (await scrypt(input.password, user.salt, 64)).toString('hex');
      if (!safeEqual(candidate, user.passwordHash)) return send(res, 401, { error: 'INVALID_CREDENTIALS' });
      const token = randomBytes(32).toString('base64url');
      const expiresAt = new Date(Date.now() + SESSION_HOURS * 60 * 60 * 1000).toISOString();
      store.sessions = store.sessions.filter(s => Date.parse(s.expiresAt) > Date.now());
      store.sessions.push({ id: randomUUID(), userId: user.id, tokenHash: digest(token), createdAt: new Date().toISOString(), expiresAt });
      audit('USER_LOGIN', user.id, user.id);
      await persist();
      return send(res, 200, { token, tokenType: 'Bearer', expiresAt, user: publicUser(user) });
    }

    const auth = await authenticate(req);
    if (req.method === 'GET' && url.pathname === '/v1/auth/me') {
      if (!auth) return send(res, 401, { error: 'UNAUTHENTICATED' });
      return send(res, 200, { user: publicUser(auth.user), session: { expiresAt: auth.session.expiresAt } });
    }
    if (req.method === 'POST' && url.pathname === '/v1/auth/logout') {
      if (!auth) return send(res, 401, { error: 'UNAUTHENTICATED' });
      store.sessions = store.sessions.filter(s => s.id !== auth.session.id);
      audit('USER_LOGOUT', auth.user.id, auth.user.id);
      await persist();
      return send(res, 200, { status: 'logged_out' });
    }

    const profileRoutes = [
      { path: '/v1/learner/profile', roles: ['LEARNER'] },
      { path: '/v1/guardian/profile', roles: ['GUARDIAN'] },
      { path: '/v1/tutor/profile', roles: ['TUTOR'] }
    ];
    const profileRoute = profileRoutes.find(r => r.path === url.pathname);
    if (profileRoute && (req.method === 'GET' || req.method === 'PUT')) {
      if (!auth) return send(res, 401, { error: 'UNAUTHENTICATED' });
      if (!requireRole(auth, profileRoute.roles)) return send(res, 403, { error: 'FORBIDDEN', message: 'This endpoint is not available for your account role.' });
      const key = `${auth.user.role.toLowerCase()}Profile`;
      if (req.method === 'GET') return send(res, 200, { profile: auth.user[key] || {} });
      const input = await body(req);
      const allowedFields = auth.user.role === 'LEARNER' ? ['grade', 'curriculum'] : auth.user.role === 'GUARDIAN' ? ['relationship'] : ['bio', 'subjects', 'curricula'];
      const profile = {};
      for (const field of allowedFields) if (input[field] !== undefined) profile[field] = input[field];
      if (auth.user.role === 'LEARNER' && profile.grade !== undefined && !grades.includes(Number(profile.grade))) return send(res, 400, { error: 'INVALID_GRADE' });
      if (auth.user.role === 'LEARNER' && profile.curriculum !== undefined && !curricula.includes(profile.curriculum)) return send(res, 400, { error: 'INVALID_CURRICULUM' });
      if (auth.user.role === 'TUTOR' && profile.curricula !== undefined && (!Array.isArray(profile.curricula) || profile.curricula.some(c => !curricula.includes(c)))) return send(res, 400, { error: 'INVALID_CURRICULA' });
      auth.user[key] = { ...(auth.user[key] || {}), ...profile };
      audit('PROFILE_UPDATED', auth.user.id, auth.user.id, { role: auth.user.role });
      await persist();
      return send(res, 200, { profile: auth.user[key] });
    }

    if (req.method === 'POST' && url.pathname === '/v1/tutor-applications') {
      const input = await body(req);
      const { displayName, email, requestedScopes } = input;
      if (typeof displayName !== 'string' || displayName.trim().length < 2 || typeof email !== 'string' || !/^\S+@\S+\.\S+$/.test(email) || !Array.isArray(requestedScopes) || requestedScopes.length < 1 || requestedScopes.length > 9) return send(res, 400, { error: 'VALIDATION_ERROR', message: 'Provide a displayName, valid email and 1–9 requestedScopes.' });
      for (const s of requestedScopes) if (!curricula.includes(s.curriculum) || !grades.includes(Number(s.grade)) || !subjects.includes(s.subject)) return send(res, 400, { error: 'INVALID_SCOPE', message: 'Each scope must use a supported curriculum, grade and subject.' });
      const app = { id: randomUUID(), displayName: displayName.trim(), email: email.trim().toLowerCase(), requestedScopes: requestedScopes.map(s => ({ curriculum: s.curriculum, grade: Number(s.grade), subject: s.subject, status: 'PENDING' })), status: 'SUBMITTED', createdAt: new Date().toISOString() };
      store.applications.push(app); audit('TUTOR_APPLICATION_SUBMITTED', 'applicant', app.id); await persist();
      return send(res, 201, { application: app });
    }

    if (url.pathname.startsWith('/v1/admin/')) {
      if (!admin(req)) return send(res, 401, { error: 'UNAUTHENTICATED', message: 'Administrator authentication required.' });
      if (req.method === 'GET' && url.pathname === '/v1/admin/tutor-applications') return send(res, 200, { items: store.applications });
      if (req.method === 'GET' && url.pathname === '/v1/admin/audit') return send(res, 200, { items: store.audit });
      if (req.method === 'GET' && url.pathname === '/v1/admin/users') return send(res, 200, { items: store.users.map(publicUser) });
      const match = url.pathname.match(/^\/v1\/admin\/tutor-applications\/([\w-]+)\/decision$/);
      if (req.method === 'POST' && match) {
        const app = store.applications.find(a => a.id === match[1]);
        if (!app) return send(res, 404, { error: 'NOT_FOUND' });
        const input = await body(req);
        if (!['APPROVED', 'REJECTED', 'INFORMATION_REQUIRED'].includes(input.status) || typeof input.reason !== 'string' || input.reason.trim().length < 5) return send(res, 400, { error: 'VALIDATION_ERROR', message: 'Provide an allowed status and a reason of at least five characters.' });
        app.status = input.status; app.updatedAt = new Date().toISOString(); app.decisionReason = input.reason.trim();
        audit('TUTOR_APPLICATION_DECISION', 'administrator', app.id, { status: app.status }); await persist();
        return send(res, 200, { application: app });
      }
    }
    return send(res, 404, { error: 'NOT_FOUND', message: 'Route not found.' });
  } catch (e) {
    return send(res, e.status || 500, { error: e.status ? 'REQUEST_ERROR' : 'INTERNAL_ERROR', message: e.status ? e.message : 'An unexpected error occurred.' });
  }
});

if (process.env.NODE_ENV !== 'test' && !ON_VERCEL) server.listen(PORT, () => console.log(`EduTutor pilot API listening on http://localhost:${PORT} (${databasePool ? 'PostgreSQL' : 'JSON development store'})`));
server.on('close', async () => { if (databasePool) await databasePool.end(); });
export { server };
