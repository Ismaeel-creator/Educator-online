import { randomBytes, randomUUID } from 'node:crypto';
import { encodePassword, verifyPassword, hashToken, safeEqual } from './pool.js';
const roles = ['LEARNER', 'GUARDIAN', 'TUTOR'];
const curricula = ['CAPS', 'IEB'];
const grades = [10, 11, 12];
const subjects = ['MATHEMATICS', 'LIFE_SCIENCES', 'PHYSICAL_SCIENCES'];
const statuses = ['APPROVED', 'REJECTED', 'INFORMATION_REQUIRED'];
const publicUser = u => ({ id: u.id, email: u.email, displayName: u.display_name, role: u.role, status: u.status, createdAt: u.created_at });
const adminOK = (req, token) => token && safeEqual(req.headers.authorization || '', `Bearer ${token}`);
export async function handleDatabaseRequest({ pool, req, res, url, send, body, adminToken, sessionHours = 12, notifyBookingDecision }) {
  const path = url.pathname;
  if (req.method === 'GET' && path === '/ready') {
    try { await pool.query('SELECT 1'); return send(res, 200, { status: 'ready', storage: 'postgresql' }); }
    catch { return send(res, 503, { status: 'not_ready', storage: 'postgresql' }); }
  }
  if (req.method === 'POST' && path === '/v1/auth/register') {
    const input = await body(req); const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : ''; const name = typeof input.displayName === 'string' ? input.displayName.trim() : '';
    if (!/^\S+@\S+\.\S+$/.test(email) || email.length > 254 || name.length < 2 || name.length > 100 || typeof input.password !== 'string' || input.password.length < 12 || input.password.length > 128 || !roles.includes(input.role)) return send(res, 400, { error: 'VALIDATION_ERROR' });
    const passwordHash = await encodePassword(input.password); const client = await pool.connect();
    try { await client.query('BEGIN'); const result = await client.query('INSERT INTO users(email,display_name,role,password_hash) VALUES($1,$2,$3,$4) RETURNING *', [email,name,input.role,passwordHash]); const user = result.rows[0];
      if (input.role === 'LEARNER') await client.query('INSERT INTO learner_profiles(user_id) VALUES($1)', [user.id]);
      if (input.role === 'GUARDIAN') await client.query('INSERT INTO guardian_profiles(user_id) VALUES($1)', [user.id]);
      if (input.role === 'TUTOR') await client.query('INSERT INTO tutor_profiles(user_id) VALUES($1)', [user.id]);
      await client.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)', [user.id,'USER_REGISTERED','USER',user.id,JSON.stringify({role:user.role})]); await client.query('COMMIT'); return send(res,201,{user:publicUser(user)});
    } catch (e) { await client.query('ROLLBACK'); if (e.code === '23505') return send(res,409,{error:'EMAIL_ALREADY_REGISTERED'}); throw e; } finally { client.release(); }
  }
  if ((req.method === 'GET' && path === '/v1/auth/me') || (req.method === 'POST' && path === '/v1/auth/logout')) {
    const match = (req.headers.authorization || '').match(/^Bearer ([A-Za-z0-9_-]{40,})$/);
    if (!match) return send(res,401,{error:'UNAUTHENTICATED'});
    const found = await pool.query("SELECT u.*,s.id AS session_id,s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.status='ACTIVE'",[hashToken(match[1])]);
    const row=found.rows[0]; if(!row) return send(res,401,{error:'UNAUTHENTICATED'});
    if(req.method==='GET') return send(res,200,{user:publicUser(row),session:{expiresAt:row.expires_at}});
    await pool.query('UPDATE sessions SET revoked_at=now() WHERE id=$1',[row.session_id]); await pool.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id) VALUES($1,$2,$3,$4)',[row.id,'USER_LOGOUT','USER',row.id]); return send(res,200,{status:'logged_out'});
  }
  if (req.method === 'POST' && path === '/v1/auth/login') {
    const input = await body(req); const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : ''; const found = await pool.query("SELECT * FROM users WHERE email=$1 AND status='ACTIVE'",[email]); const user = found.rows[0];
    if (!user || typeof input.password !== 'string' || !(await verifyPassword(input.password,user.password_hash))) return send(res,401,{error:'INVALID_CREDENTIALS'});
    const token = randomBytes(32).toString('base64url'); const expiresAt = new Date(Date.now()+sessionHours*3600000); await pool.query('INSERT INTO sessions(user_id,token_hash,expires_at) VALUES($1,$2,$3)',[user.id,hashToken(token),expiresAt]); await pool.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id) VALUES($1,$2,$3,$4)',[user.id,'USER_LOGIN','USER',user.id]); return send(res,200,{token,tokenType:'Bearer',expiresAt:expiresAt.toISOString(),user:publicUser(user)});
  }
  // Authenticated profiles and guardian relationships are handled here so PostgreSQL
  // mode never falls through to the JSON development store.
  const bearer = (req.headers.authorization || '').match(/^Bearer ([A-Za-z0-9_-]{40,})$/);
  let authUser = null;
  if (bearer) {
    const authResult = await pool.query("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.status='ACTIVE'", [hashToken(bearer[1])]);
    authUser = authResult.rows[0] || null;
  }
  const profilePath = {'/v1/learner/profile':'LEARNER','/v1/guardian/profile':'GUARDIAN','/v1/tutor/profile':'TUTOR'}[path];
  if (profilePath && (req.method === 'GET' || req.method === 'PUT')) {
    if (!authUser) return send(res,401,{error:'UNAUTHENTICATED'});
    if (authUser.role !== profilePath) return send(res,403,{error:'FORBIDDEN'});
    if (profilePath === 'LEARNER') {
      if (req.method === 'GET') { const r=await pool.query('SELECT grade,curriculum,created_at,updated_at FROM learner_profiles WHERE user_id=$1',[authUser.id]); return send(res,200,{profile:r.rows[0]||{}}); }
      const input=await body(req); const grade=input.grade===undefined?undefined:Number(input.grade); const curriculum=input.curriculum;
      if ((grade!==undefined && !grades.includes(grade)) || (curriculum!==undefined && !curricula.includes(curriculum))) return send(res,400,{error:'INVALID_PROFILE'});
      const r=await pool.query('UPDATE learner_profiles SET grade=COALESCE($2,grade),curriculum=COALESCE($3,curriculum),updated_at=now() WHERE user_id=$1 RETURNING grade,curriculum,updated_at',[authUser.id,grade??null,curriculum??null]);
      await pool.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',[authUser.id,'LEARNER_PROFILE_UPDATED','LEARNER_PROFILE',authUser.id,JSON.stringify({grade,curriculum})]); return send(res,200,{profile:r.rows[0]});
    }
    if (profilePath === 'GUARDIAN') {
      const r=await pool.query('SELECT created_at FROM guardian_profiles WHERE user_id=$1',[authUser.id]);
      if(req.method==='GET') return send(res,200,{profile:r.rows[0]||{}});
      return send(res,400,{error:'NO_EDITABLE_FIELDS'});
    }
    if (req.method==='GET') { const r=await pool.query('SELECT biography,qualifications_submitted,created_at,updated_at FROM tutor_profiles WHERE user_id=$1',[authUser.id]); return send(res,200,{profile:r.rows[0]||{}}); }
    const input=await body(req); if(input.biography!==undefined && (typeof input.biography!=='string'||input.biography.trim().length>2000)) return send(res,400,{error:'INVALID_BIOGRAPHY'});
    const r=await pool.query('UPDATE tutor_profiles SET biography=COALESCE($2,biography),updated_at=now() WHERE user_id=$1 RETURNING biography,qualifications_submitted,updated_at',[authUser.id,input.biography?.trim()??null]);
    await pool.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',[authUser.id,'TUTOR_PROFILE_UPDATED','TUTOR_PROFILE',authUser.id,JSON.stringify({biographyUpdated:input.biography!==undefined})]); return send(res,200,{profile:r.rows[0]});
  }
  if (path === '/v1/guardian/learners' && (req.method==='GET'||req.method==='POST')) {
    if(!authUser) return send(res,401,{error:'UNAUTHENTICATED'});
    if(authUser.role!=='GUARDIAN') return send(res,403,{error:'FORBIDDEN'});
    if(req.method==='GET') { const r=await pool.query('SELECT l.id,l.status,l.relationship,l.created_at,u.display_name AS learner_name,u.email AS learner_email FROM guardian_learner_links l JOIN users u ON u.id=l.learner_id WHERE l.guardian_id=$1 ORDER BY l.created_at DESC',[authUser.id]); return send(res,200,{items:r.rows}); }
    const input=await body(req); const email=typeof input.learnerEmail==='string'?input.learnerEmail.trim().toLowerCase():''; const relationship=typeof input.relationship==='string'?input.relationship.trim():'';
    if(!/^\S+@\S+\.\S+$/.test(email)||relationship.length<2||relationship.length>60) return send(res,400,{error:'VALIDATION_ERROR'});
    const learner=await pool.query("SELECT u.id FROM users u JOIN learner_profiles p ON p.user_id=u.id WHERE u.email=$1 AND u.role='LEARNER' AND u.status='ACTIVE'",[email]);
    if(learner.rowCount) { try { const link=await pool.query('INSERT INTO guardian_learner_links(guardian_id,learner_id,relationship) VALUES($1,$2,$3) ON CONFLICT(guardian_id,learner_id) DO NOTHING RETURNING id,status,relationship,created_at',[authUser.id,learner.rows[0].id,relationship]); if(link.rowCount) await pool.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',[authUser.id,'GUARDIAN_LINK_REQUESTED','GUARDIAN_LEARNER_LINK',link.rows[0].id,JSON.stringify({status:'PENDING_VERIFICATION'})]); } catch(e) { if(e.code!=='23503') throw e; } }
    return send(res,202,{status:'request_received',message:'If the learner account is eligible, a link request has been recorded and will require verification.'});
  }
  if (req.method==='GET' && path==='/v1/learner/guardians') {
    if(!authUser) return send(res,401,{error:'UNAUTHENTICATED'}); if(authUser.role!=='LEARNER') return send(res,403,{error:'FORBIDDEN'});
    const r=await pool.query('SELECT l.id,l.status,l.relationship,l.created_at,u.display_name AS guardian_name FROM guardian_learner_links l JOIN users u ON u.id=l.guardian_id WHERE l.learner_id=$1 ORDER BY l.created_at DESC',[authUser.id]); return send(res,200,{items:r.rows});
  }
  if (req.method==='GET' && path==='/v1/tutor/approved-scopes') {
    if(!authUser) return send(res,401,{error:'UNAUTHENTICATED'}); if(authUser.role!=='TUTOR') return send(res,403,{error:'FORBIDDEN'});
    const r=await pool.query("SELECT curriculum,grade,subject,status,decided_at FROM tutor_scope_approvals WHERE tutor_id=$1 AND status='APPROVED' ORDER BY curriculum,grade,subject",[authUser.id]); return send(res,200,{items:r.rows});
  }
  if (req.method === 'POST' && path === '/v1/tutor-applications') {
    const input = await body(req); const {displayName,email,requestedScopes} = input;
    if (typeof displayName !== 'string' || displayName.trim().length < 2 || typeof email !== 'string' || !/^\S+@\S+\.\S+$/.test(email) || !Array.isArray(requestedScopes) || requestedScopes.length < 1 || requestedScopes.length > 9) return send(res,400,{error:'VALIDATION_ERROR'});
    if (requestedScopes.some(s=>!curricula.includes(s.curriculum)||!grades.includes(Number(s.grade))||!subjects.includes(s.subject))) return send(res,400,{error:'INVALID_SCOPE'});
    const client = await pool.connect(); try { await client.query('BEGIN'); const userResult = await client.query("INSERT INTO users(email,display_name,role,password_hash,status) VALUES($1,$2,'TUTOR',$3,'PENDING') ON CONFLICT(email) DO UPDATE SET email=EXCLUDED.email WHERE users.role='TUTOR' RETURNING id",[email.trim().toLowerCase(),displayName.trim(),'application-pending-no-login']); if (!userResult.rowCount) { await client.query('ROLLBACK'); return send(res,409,{error:'EMAIL_ALREADY_REGISTERED'}); }
      const tutorId=userResult.rows[0].id; await client.query('INSERT INTO tutor_profiles(user_id) VALUES($1) ON CONFLICT(user_id) DO NOTHING',[tutorId]); const app=(await client.query("INSERT INTO tutor_applications(tutor_id) VALUES($1) RETURNING *",[tutorId])).rows[0]; const scopes=[];
      for (const s of requestedScopes) scopes.push((await client.query("INSERT INTO tutor_scope_approvals(tutor_id,application_id,curriculum,grade,subject) VALUES($1,$2,$3,$4,$5) RETURNING curriculum,grade,subject,status",[tutorId,app.id,s.curriculum,Number(s.grade),s.subject])).rows[0]);
      await client.query('INSERT INTO audit_events(action,entity_type,entity_id,details) VALUES($1,$2,$3,$4)', ['TUTOR_APPLICATION_SUBMITTED','TUTOR_APPLICATION',app.id,JSON.stringify({requestedScopes:scopes.length})]); await client.query('COMMIT'); return send(res,201,{application:{id:app.id,displayName:displayName.trim(),email:email.trim().toLowerCase(),status:app.status,requestedScopes:scopes,createdAt:app.submitted_at}});
    } catch(e) { await client.query('ROLLBACK'); if(e.code==='23505') return send(res,409,{error:'SCOPE_ALREADY_SUBMITTED'}); throw e; } finally {client.release();}
  }
  if (path.startsWith('/v1/admin/')) {
    const adminBearer = (req.headers.authorization || '').match(/^Bearer ([A-Za-z0-9_-]{40,})$/);
    let adminId = null;
    if (adminBearer) {
      const result = await pool.query("SELECT u.id,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.status='ACTIVE'", [hashToken(adminBearer[1])]);
      if (result.rows[0]?.role === 'ADMIN') adminId = result.rows[0].id;
    }
    if (!adminId && !adminOK(req,adminToken)) return send(res,401,{error:'UNAUTHENTICATED'});
    if (req.method==='GET' && path==='/v1/admin/bookings') {
      const r=await pool.query('SELECT * FROM bookings ORDER BY preferred_date ASC,preferred_time ASC,created_at DESC LIMIT 300');
      return send(res,200,{items:r.rows});
    }
    const bookingMatch=path.match(/^\/v1\/admin\/bookings\/([\w-]+)\/status$/);
    if (req.method==='PATCH' && bookingMatch) {
      const input=await body(req);
      if(!['APPROVED','REJECTED','CANCELLED'].includes(input.status)||(input.note!==undefined&&(typeof input.note!=='string'||input.note.length>1000))) return send(res,400,{error:'VALIDATION_ERROR'});
      const updated=await pool.query('UPDATE bookings SET status=$1,admin_note=$2,updated_at=now() WHERE id=$3 RETURNING *',[input.status,input.note?.trim()||null,bookingMatch[1]]);
      if(!updated.rowCount) return send(res,404,{error:'NOT_FOUND'});
      try { await notifyBookingDecision?.(updated.rows[0]); } catch(error) { console.error('Booking decision email failed:',error.message); }
      await pool.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',[adminId,'BOOKING_STATUS_UPDATED','BOOKING',bookingMatch[1],JSON.stringify({status:input.status})]);
      return send(res,200,{booking:updated.rows[0]});
    }
    if (req.method==='GET' && path==='/v1/admin/tutor-applications') { const r=await pool.query(`SELECT a.id,a.status,a.submitted_at,u.display_name,u.email,COALESCE(json_agg(json_build_object('curriculum',s.curriculum,'grade',s.grade,'subject',s.subject,'status',s.status)) FILTER (WHERE s.id IS NOT NULL),'[]') AS requested_scopes FROM tutor_applications a JOIN tutor_profiles t ON t.user_id=a.tutor_id JOIN users u ON u.id=t.user_id LEFT JOIN tutor_scope_approvals s ON s.application_id=a.id GROUP BY a.id,u.display_name,u.email ORDER BY a.submitted_at DESC`); return send(res,200,{items:r.rows}); }
    if (req.method==='GET' && path==='/v1/admin/audit') { const r=await pool.query('SELECT id,actor_id,action,entity_type,entity_id,details,created_at FROM audit_events ORDER BY created_at DESC LIMIT 500'); return send(res,200,{items:r.rows}); }
    if (req.method==='GET' && path==='/v1/admin/users') { const r=await pool.query('SELECT id,email,display_name,role,status,created_at FROM users ORDER BY created_at DESC LIMIT 500'); return send(res,200,{items:r.rows.map(publicUser)}); }
    if(req.method==='GET' && path==='/v1/admin/guardian-links') { const r=await pool.query('SELECT l.id,l.status,l.relationship,l.created_at,g.display_name AS guardian_name,g.email AS guardian_email,u.display_name AS learner_name,u.email AS learner_email FROM guardian_learner_links l JOIN users g ON g.id=l.guardian_id JOIN users u ON u.id=l.learner_id ORDER BY l.created_at DESC LIMIT 500'); return send(res,200,{items:r.rows}); }
    const linkMatch=path.match(/^\/v1\/admin\/guardian-links\/([\w-]+)\/verify$/);
    if(req.method==='POST' && linkMatch) { const input=await body(req); if(!['ACTIVE','REVOKED'].includes(input.status)) return send(res,400,{error:'INVALID_STATUS'}); const r=await pool.query('UPDATE guardian_learner_links SET status=$1,verified_at=CASE WHEN $1=\'ACTIVE\' THEN now() ELSE verified_at END WHERE id=$2 RETURNING id,status,relationship,verified_at',[input.status,linkMatch[1]]); if(!r.rowCount) return send(res,404,{error:'NOT_FOUND'}); await pool.query('INSERT INTO audit_events(action,entity_type,entity_id,details) VALUES($1,$2,$3,$4)', ['GUARDIAN_LINK_REVIEWED','GUARDIAN_LEARNER_LINK',linkMatch[1],JSON.stringify({status:input.status})]); return send(res,200,{link:r.rows[0]}); }
    const match=path.match(/^\/v1\/admin\/tutor-applications\/([\w-]+)\/decision$/);
    if (req.method==='POST' && match) { const input=await body(req); if(!statuses.includes(input.status)||typeof input.reason!=='string'||input.reason.trim().length<5) return send(res,400,{error:'VALIDATION_ERROR'}); const client=await pool.connect(); try {await client.query('BEGIN'); const upd=await client.query('UPDATE tutor_applications SET status=$1,decided_at=now(),decision_reason=$2 WHERE id=$3 RETURNING *',[input.status,input.reason.trim(),match[1]]); if(!upd.rowCount){await client.query('ROLLBACK');return send(res,404,{error:'NOT_FOUND'});} await client.query('UPDATE tutor_scope_approvals SET status=$1,decided_at=now(),decision_reason=$2 WHERE application_id=$3',[input.status==='APPROVED'?'APPROVED':input.status==='REJECTED'?'REJECTED':'PENDING',input.reason.trim(),match[1]]); await client.query('UPDATE users SET status=$1,updated_at=now() WHERE id=(SELECT tutor_id FROM tutor_applications WHERE id=$2)',[input.status==='APPROVED'?'ACTIVE':input.status==='REJECTED'?'SUSPENDED':'PENDING',match[1]]); await client.query('INSERT INTO audit_events(action,entity_type,entity_id,details) VALUES($1,$2,$3,$4)', ['TUTOR_APPLICATION_DECISION','TUTOR_APPLICATION',match[1],JSON.stringify({status:input.status})]); await client.query('COMMIT'); return send(res,200,{application:upd.rows[0]});} catch(e){await client.query('ROLLBACK');throw e;} finally{client.release();}}
  }
  return null;
}
