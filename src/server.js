import http from 'node:http';
import { randomUUID, randomBytes, createHash, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { readFile, writeFile, mkdir, rename } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { createPool, encodePassword, verifyPassword } from './db/pool.js';
import { handleDatabaseRequest } from './db/handler.js';

const scrypt = promisify(scryptCallback);
const PORT = Number(process.env.PORT || 8080);
const DATA_FILE = resolve(process.env.DATA_FILE || './data/pilot-store.json');
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'local-development-only-change-me';
const SESSION_HOURS = Number(process.env.SESSION_HOURS || 12);
const ON_VERCEL = Boolean(process.env.VERCEL);
if (ON_VERCEL && !process.env.DATABASE_URL) throw new Error('DATABASE_URL is required on Vercel (the JSON store needs a writable disk)');
if (ON_VERCEL && ADMIN_TOKEN === 'local-development-only-change-me' && !(process.env.ADMIN_EMAIL && process.env.ADMIN_INITIAL_PASSWORD)) throw new Error('Configure the administrator account environment variables in Vercel.');
const databasePool = process.env.DATABASE_URL ? await createPool() : null;
if (databasePool && process.env.ADMIN_EMAIL && process.env.ADMIN_INITIAL_PASSWORD) {
  const email = process.env.ADMIN_EMAIL.trim().toLowerCase();
  const password = process.env.ADMIN_INITIAL_PASSWORD;
  if (email !== 'doclangy@gmail.com' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 14 || password.length > 128) throw new Error('ADMIN_EMAIL must be doclangy@gmail.com and ADMIN_INITIAL_PASSWORD must be 14–128 characters');
  const existing = await databasePool.query('SELECT id, role, password_hash FROM users WHERE email=$1', [email]);
  if (!existing.rowCount) {
    const passwordHash = await encodePassword(password);
    await databasePool.query("INSERT INTO users(email,display_name,role,status,password_hash) VALUES($1,$2,'ADMIN','ACTIVE',$3)", [email, 'AfterSchool 365 Administrator', passwordHash]);
    console.log('Bootstrapped administrator account:', email);
  } else if (existing.rows[0].role !== 'ADMIN' || !(await verifyPassword(password, existing.rows[0].password_hash))) {
    const passwordHash = await encodePassword(password);
    await databasePool.query("UPDATE users SET display_name=$2,role='ADMIN',status='ACTIVE',password_hash=$3,updated_at=now() WHERE id=$1", [existing.rows[0].id, 'AfterSchool 365 Administrator', passwordHash]);
    await databasePool.query('UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL', [existing.rows[0].id]);
    console.log('Created or repaired configured administrator account:', email);
  }
}
const allowedOrigins = (process.env.CORS_ORIGINS || 'http://localhost:3000').split(',').map(s => s.trim());
const curricula = ['CAPS', 'IEB'];
const grades = [10, 11, 12];
const subjects = ['MATHEMATICS', 'LIFE_SCIENCES', 'PHYSICAL_SCIENCES'];
const roles = ['LEARNER', 'GUARDIAN', 'TUTOR'];

async function loadStore() {
  try {
    const loaded = JSON.parse(await readFile(DATA_FILE, 'utf8'));
    return { applications: [], audit: [], users: [], sessions: [], bookings: [], ...loaded };
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
    return { applications: [], audit: [], users: [], sessions: [], bookings: [] };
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
    if (raw.length > 4_400_000) throw Object.assign(new Error('Request body too large'), { status: 413 });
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

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);
}
async function sendBookingEmail(to, subject, html) {
  if (!process.env.RESEND_API_KEY) return { sent: false, reason: 'RESEND_API_KEY is not configured' };
  const from = process.env.BOOKING_FROM_EMAIL || 'AfterSchool 365 <onboarding@resend.dev>';
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: `Bearer ${process.env.RESEND_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({ from, to: [to], subject, html })
  });
  if (!response.ok) {
    const detail = await response.text();
    throw new Error(`Email provider returned ${response.status}: ${detail.slice(0, 300)}`);
  }
  return { sent: true };
}
async function notifyNewBooking(booking) {
  if (!process.env.RESEND_API_KEY) return 'UNCONFIGURED';
  const date = escapeHtml(booking.preferred_date || booking.preferredDate);
  const time = escapeHtml(String(booking.preferred_time || booking.preferredTime).slice(0, 5));
  const name = escapeHtml(booking.learner_name || booking.learnerName);
  const email = escapeHtml(booking.learner_email || booking.learnerEmail);
  const phone = escapeHtml(booking.learner_phone || booking.learnerPhone);
  const curriculum = escapeHtml(booking.curriculum);
  const grade = escapeHtml(booking.grade);
  const subject = escapeHtml(booking.subject.replaceAll('_', ' '));
  const message = escapeHtml(booking.message || 'No additional message');
  const adminHtml = `<h2>New tutoring booking request</h2><p><strong>Learner:</strong> ${name}</p><p><strong>Email:</strong> ${email}</p><p><strong>Contact:</strong> ${phone}</p><p><strong>Curriculum:</strong> ${curriculum}</p><p><strong>Grade:</strong> ${grade}</p><p><strong>Subject:</strong> ${subject}</p><p><strong>Preferred date:</strong> ${date}</p><p><strong>Preferred time:</strong> ${time}</p><p><strong>Message:</strong> ${message}</p><p>Status: Pending educator approval.</p>`;
  const learnerHtml = `<h2>Your tutoring request has been received</h2><p>Hello ${name},</p><p>Your request for ${subject}, Grade ${grade}, on ${date} at ${time} has been received.</p><p>This is a request only. Your lesson is not confirmed until the educator approves it.</p>`;
  const results = await Promise.allSettled([
    sendBookingEmail('razlangeveldt@gmail.com', 'New AfterSchool 365 tutoring booking request', adminHtml),
    sendBookingEmail(booking.learner_email || booking.learnerEmail, 'We received your tutoring booking request', learnerHtml)
  ]);
  return results.every(x => x.status === 'fulfilled' && x.value.sent) ? 'SENT' : 'FAILED';
}
async function notifyBookingDecision(booking) {
  if (!process.env.RESEND_API_KEY) return;
  const status = escapeHtml(booking.status);
  const note = escapeHtml(booking.admin_note || booking.adminNote || 'No additional note was provided.');
  const name = escapeHtml(booking.learner_name || booking.learnerName);
  const date = escapeHtml(booking.preferred_date || booking.preferredDate);
  const time = escapeHtml(String(booking.preferred_time || booking.preferredTime).slice(0, 5));
  await sendBookingEmail(booking.learner_email || booking.learnerEmail, `Your tutoring booking request was ${status.toLowerCase()}`, `<h2>Booking request update</h2><p>Hello ${name},</p><p>Your request for ${date} at ${time} has been <strong>${status.toLowerCase()}</strong>.</p><p>${note}</p>`);
}

async function sendAuthEmail({ to, subject, html }) {
  const result = await sendBookingEmail(to, subject, html);
  if (!result.sent) throw new Error(result.reason || 'Email service is not configured');
}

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
    if (databasePool) { const handled = await handleDatabaseRequest({ pool: databasePool, req, res, url, send, body, adminToken: ADMIN_TOKEN, sessionHours: SESSION_HOURS, notifyBookingDecision, sendAuthEmail }); if (handled !== null) return; }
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


    if (req.method === 'POST' && url.pathname === '/v1/bookings') {
      const input = await body(req);
      const learnerName = typeof input.learnerName === 'string' ? input.learnerName.trim() : '';
      const learnerEmail = typeof input.learnerEmail === 'string' ? input.learnerEmail.trim().toLowerCase() : '';
      const learnerPhone = typeof input.learnerPhone === 'string' ? input.learnerPhone.trim() : '';
      const curriculum = input.curriculum;
      const grade = Number(input.grade);
      const subject = input.subject;
      const preferredDate = input.preferredDate;
      const preferredTime = input.preferredTime;
      const message = typeof input.message === 'string' ? input.message.trim() : '';
      const allowedSubjects = ['MATHEMATICS', 'LIFE_SCIENCES', 'PHYSICAL_SCIENCES'];
      const parsedDate = typeof preferredDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(preferredDate) ? new Date(`${preferredDate}T00:00:00.000Z`) : null;
      const southAfricanToday = new Intl.DateTimeFormat('en-CA', { timeZone: 'Africa/Johannesburg', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());
      const dateValid = Boolean(parsedDate && !Number.isNaN(parsedDate.getTime()) && parsedDate.toISOString().slice(0, 10) === preferredDate && preferredDate >= southAfricanToday);
      if (learnerName.length < 2 || learnerName.length > 100 || !/^\S+@\S+\.\S+$/.test(learnerEmail) || learnerEmail.length > 254 || learnerPhone.length < 7 || learnerPhone.length > 40 || !curricula.includes(curriculum) || !grades.includes(grade) || !allowedSubjects.includes(subject) || !dateValid || !/^([01]\d|2[0-3]):[0-5]\d$/.test(preferredTime || '') || message.length > 1500) {
        return send(res, 400, { error: 'VALIDATION_ERROR', message: 'Check your contact details, curriculum, grade, subject, date and preferred time.' });
      }
      const booking = { id: randomUUID(), learner_name: learnerName, learner_email: learnerEmail, learner_phone: learnerPhone, curriculum, grade, subject, preferred_date: preferredDate, preferred_time: preferredTime, message, status: 'PENDING', admin_note: null, created_at: new Date().toISOString() };
      if (databasePool) {
        const saved = await databasePool.query(
          'INSERT INTO bookings(learner_name,learner_email,learner_phone,curriculum,grade,subject,preferred_date,preferred_time,message) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *',
          [learnerName, learnerEmail, learnerPhone, curriculum, grade, subject, preferredDate, preferredTime, message || null]
        );
        Object.assign(booking, saved.rows[0]);
      } else {
        store.bookings.push(booking);
        await persist();
      }
      let emailStatus = 'UNCONFIGURED';
      try { emailStatus = await notifyNewBooking(booking); } catch (error) { emailStatus = 'FAILED'; console.error('Booking email notification failed:', error.message); }
      if (databasePool) await databasePool.query('UPDATE bookings SET notification_status=$1 WHERE id=$2', [emailStatus, booking.id]);
      else { const item = store.bookings.find(x => x.id === booking.id); if (item) item.notification_status = emailStatus; await persist(); }
      return send(res, 201, { booking: { id: booking.id, status: 'PENDING' }, emailStatus, message: 'Your booking request has been received. It is not confirmed until the educator approves it.' });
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
      const authenticatedAdmin = await authenticate(req);
      const adminSession = authenticatedAdmin || (admin(req) ? { user: { id: 'legacy-admin-token', role: 'ADMIN', displayName: 'Administrator' } } : null);
      if (!adminSession || adminSession.user.role !== 'ADMIN') return send(res, 401, { error: 'UNAUTHENTICATED', message: 'Administrator sign-in required.' });

      if (req.method === 'GET' && url.pathname === '/v1/admin/bookings') {
        if (databasePool) {
          const result = await databasePool.query('SELECT * FROM bookings ORDER BY preferred_date ASC, preferred_time ASC, created_at DESC LIMIT 300');
          return send(res, 200, { items: result.rows });
        }
        return send(res, 200, { items: [...store.bookings].sort((a,b) => String(a.preferred_date).localeCompare(String(b.preferred_date))) });
      }
      const bookingDecision = url.pathname.match(/^\/v1\/admin\/bookings\/([\w-]+)\/status$/);
      if (req.method === 'PATCH' && bookingDecision) {
        const input = await body(req);
        if (!['APPROVED', 'REJECTED', 'CANCELLED'].includes(input.status) || (input.note !== undefined && (typeof input.note !== 'string' || input.note.length > 1000))) return send(res, 400, { error: 'VALIDATION_ERROR' });
        let updated;
        if (databasePool) {
          const result = await databasePool.query('UPDATE bookings SET status=$1,admin_note=$2,updated_at=now() WHERE id=$3 RETURNING *', [input.status, input.note?.trim() || null, bookingDecision[1]]);
          updated = result.rows[0];
        } else {
          updated = store.bookings.find(x => x.id === bookingDecision[1]);
          if (updated) { updated.status = input.status; updated.admin_note = input.note?.trim() || null; updated.updated_at = new Date().toISOString(); await persist(); }
        }
        if (!updated) return send(res, 404, { error: 'NOT_FOUND' });
        try { await notifyBookingDecision(updated); }
        catch (error) { console.error('Booking decision email failed:', error.message); }
        if (databasePool) await databasePool.query('INSERT INTO audit_events(action,entity_type,entity_id,details) VALUES($1,$2,$3,$4)', ['BOOKING_STATUS_UPDATED','BOOKING',updated.id,JSON.stringify({status:updated.status})]);
        else { audit('BOOKING_STATUS_UPDATED', 'administrator', updated.id, { status: updated.status }); await persist(); }
        return send(res, 200, { booking: updated });
      }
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
    if (!e.status) {
      console.error('API request failed:', {
        method: req.method,
        path: url.pathname,
        name: e.name || 'Error',
        message: e.message || 'Unknown error',
        code: e.code || null
      });
    }
    return send(res, e.status || 500, { error: e.status ? 'REQUEST_ERROR' : 'INTERNAL_ERROR', message: e.status ? e.message : 'An unexpected error occurred.' });
  }
});

if (process.env.NODE_ENV !== 'test' && !ON_VERCEL) server.listen(PORT, () => console.log(`EduTutor pilot API listening on http://localhost:${PORT} (${databasePool ? 'PostgreSQL' : 'JSON development store'})`));
server.on('close', async () => { if (databasePool) await databasePool.end(); });
export { server };
