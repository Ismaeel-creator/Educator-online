import { randomBytes, randomUUID } from 'node:crypto';
import { assessmentKeys } from '../content/assessment-keys.js';
import { encodePassword, verifyPassword, hashToken, safeEqual } from './pool.js';
const roles = ['LEARNER', 'TUTOR'];
const curricula = ['CAPS', 'IEB'];
const grades = [10, 11, 12];
const subjects = ['MATHEMATICS', 'LIFE_SCIENCES', 'PHYSICAL_SCIENCES'];
const statuses = ['APPROVED', 'REJECTED', 'INFORMATION_REQUIRED'];
const publicUser = u => ({ id: u.id, email: u.email, displayName: u.display_name, role: u.role, status: u.status, createdAt: u.created_at });
const adminOK = (req, token) => token && safeEqual(req.headers.authorization || '', `Bearer ${token}`);
export async function handleDatabaseRequest({ pool, req, res, url, send, body, adminToken, sessionHours = 12, notifyBookingDecision, sendAuthEmail }) {
  const path = url.pathname;
  if (req.method === 'GET' && path === '/ready') {
    try { await pool.query('SELECT 1'); return send(res, 200, { status: 'ready', storage: 'postgresql' }); }
    catch { return send(res, 503, { status: 'not_ready', storage: 'postgresql' }); }
  }
  if (req.method === 'POST' && path === '/v1/auth/register') {
    const input = await body(req);
    const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
    const name = typeof input.displayName === 'string' ? input.displayName.trim() : '';
    const validEmail = value => typeof value === 'string' && value.length <= 254 && /^\S+@\S+\.\S+$/.test(value.trim());
    const grade = Number(input.grade);
    const guardians = Array.isArray(input.guardians) ? input.guardians : [];
    const scopes = Array.isArray(input.teachingScopes) ? input.teachingScopes : [];
    const tutorCurricula = Array.isArray(input.curricula) ? [...new Set(input.curricula)] : (curricula.includes(input.curriculum) ? [input.curriculum] : []);
    if (!validEmail(email) || name.length < 2 || name.length > 100 || typeof input.password !== 'string' || input.password.length < 12 || input.password.length > 128 || !roles.includes(input.role)) return send(res,400,{error:'VALIDATION_ERROR'});
    if (input.role === 'LEARNER' && (!grades.includes(grade) || !curricula.includes(input.curriculum) || guardians.length < 1 || guardians.length > 3 || guardians.some(g=>typeof g.name!=='string'||g.name.trim().length<2||g.name.trim().length>100||!validEmail(g.email)||typeof g.relationship!=='string'||g.relationship.trim().length<2||g.relationship.trim().length>60))) return send(res,400,{error:'INVALID_LEARNER_DETAILS',message:'Enter the learner grade, curriculum and at least one valid parent or guardian contact.'});
    if (input.role === 'TUTOR') {
      if (tutorCurricula.length < 1 || tutorCurricula.some(c=>!curricula.includes(c)) || scopes.length < 1 || scopes.length > 18 || scopes.some(s=>!tutorCurricula.includes(s.curriculum)||!grades.includes(Number(s.grade))||!subjects.includes(s.subject)) || tutorCurricula.some(c=>!scopes.some(s=>s.curriculum===c))) return send(res,400,{error:'INVALID_TEACHING_SCOPES',message:'Choose CAPS, IEB or both, and at least one valid grade and subject combination for each selected curriculum.'});
      if (typeof input.cvFileName!=='string'||input.cvFileName.length<5||input.cvFileName.length>180||typeof input.cvMimeType!=='string'||!['application/pdf','application/msword','application/vnd.openxmlformats-officedocument.wordprocessingml.document'].includes(input.cvMimeType)||typeof input.cvBase64!=='string'||input.cvBase64.length<20||input.cvBase64.length>4200000) return send(res,400,{error:'CV_REQUIRED',message:'Upload a PDF, DOC or DOCX CV smaller than 3 MB.'});
      if (!((input.cvMimeType==='application/pdf'&&input.cvFileName.toLowerCase().endsWith('.pdf'))||(input.cvMimeType==='application/msword'&&input.cvFileName.toLowerCase().endsWith('.doc'))||(input.cvMimeType==='application/vnd.openxmlformats-officedocument.wordprocessingml.document'&&input.cvFileName.toLowerCase().endsWith('.docx')))) return send(res,400,{error:'INVALID_CV_TYPE'});
    }
    const passwordHash=await encodePassword(input.password); const client=await pool.connect();
    try {
      await client.query('BEGIN');
      const result=await client.query("INSERT INTO users(email,display_name,role,password_hash,status) VALUES($1,$2,$3,$4,'PENDING') RETURNING *",[email,name,input.role,passwordHash]); const user=result.rows[0];
      if(input.role==='LEARNER') {
        await client.query('INSERT INTO learner_profiles(user_id,grade,curriculum) VALUES($1,$2,$3)',[user.id,grade,input.curriculum]);
        for(const g of guardians) await client.query('INSERT INTO learner_guardian_contacts(learner_id,guardian_name,guardian_email,relationship) VALUES($1,$2,$3,$4)',[user.id,g.name.trim(),g.email.trim().toLowerCase(),g.relationship.trim()]);
      }
      if(input.role==='TUTOR') {
        const cv=Buffer.from(input.cvBase64,'base64');
        if(!cv.length||cv.length>3*1024*1024) throw Object.assign(new Error('CV exceeds the 3 MB limit.'),{code:'INVALID_CV_SIZE'});
        await client.query('INSERT INTO tutor_profiles(user_id,qualifications_submitted,cv_file_name,cv_mime_type,cv_data) VALUES($1,true,$2,$3,$4)',[user.id,input.cvFileName.replace(/[\\\\/]/g,'_'),input.cvMimeType,cv]);
        const app=(await client.query("INSERT INTO tutor_applications(tutor_id) VALUES($1) RETURNING id",[user.id])).rows[0];
        for(const scope of scopes) await client.query('INSERT INTO tutor_scope_approvals(tutor_id,application_id,curriculum,grade,subject) VALUES($1,$2,$3,$4,$5)',[user.id,app.id,scope.curriculum,Number(scope.grade),scope.subject]);
      }
      await client.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',[user.id,'USER_REGISTERED','USER',user.id,JSON.stringify({role:user.role,status:'PENDING',guardianContacts:guardians.length,teachingScopes:scopes.length})]);
      await client.query('COMMIT');
      return send(res,201,{user:publicUser(user),message:'Your account has been submitted for administrator approval. You will receive an email when it is approved.'});
    } catch(e) { await client.query('ROLLBACK'); if(e.code==='23505') return send(res,409,{error:'EMAIL_ALREADY_REGISTERED'}); if(e.code==='INVALID_CV_SIZE') return send(res,400,{error:'INVALID_CV_SIZE',message:e.message}); throw e; } finally { client.release(); }
  }
  if (req.method === 'POST' && path === '/v1/auth/forgot-password') {
    const input = await body(req); const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
    if (!/^\S+@\S+\.\S+$/.test(email) || email.length > 254) return send(res,400,{error:'VALIDATION_ERROR'});
    const found = await pool.query("SELECT id,email,display_name FROM users WHERE email=$1 AND status='ACTIVE'",[email]);
    if (found.rowCount) {
      const rawToken = randomBytes(32).toString('base64url');
      await pool.query('DELETE FROM password_reset_tokens WHERE user_id=$1 OR expires_at<now()',[found.rows[0].id]);
      await pool.query('INSERT INTO password_reset_tokens(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval \'30 minutes\')',[found.rows[0].id,hashToken(rawToken)]);
      const resetUrl = (process.env.PUBLIC_APP_URL || 'https://educator-online.vercel.app') + '/reset-password.html?token=' + encodeURIComponent(rawToken);
      try { await sendAuthEmail?.({to:email,subject:'Reset your AfterSchool 365 password',html:`<h2>Password reset request</h2><p>Hello ${String(found.rows[0].display_name).replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]))},</p><p>Use the secure link below to choose a new password. This link expires in 30 minutes.</p><p><a href="${resetUrl}">Reset my password</a></p><p>If you did not request this, you can ignore this email.</p>`}); }
      catch(error) { console.error('Password reset email failed:',error.message); }
    }
    return send(res,200,{message:'If an active account exists for that email, a password reset link has been sent.'});
  }
  if (req.method === 'POST' && path === '/v1/auth/reset-password') {
    const input = await body(req); const rawToken = typeof input.token === 'string' ? input.token : ''; const password = input.password;
    if (rawToken.length < 32 || typeof password !== 'string' || password.length < 12 || password.length > 128) return send(res,400,{error:'VALIDATION_ERROR',message:'Use a valid reset link and a password between 12 and 128 characters.'});
    const passwordHash = await encodePassword(password); const client = await pool.connect();
    try { await client.query('BEGIN'); const tokenRow = await client.query('SELECT user_id FROM password_reset_tokens WHERE token_hash=$1 AND expires_at>now() FOR UPDATE',[hashToken(rawToken)]);
      if (!tokenRow.rowCount) { await client.query('ROLLBACK'); return send(res,400,{error:'INVALID_RESET_TOKEN',message:'This password reset link is invalid or has expired.'}); }
      const userId = tokenRow.rows[0].user_id;
      await client.query('UPDATE users SET password_hash=$1,updated_at=now() WHERE id=$2 AND status=\'ACTIVE\'',[passwordHash,userId]);
      await client.query('DELETE FROM password_reset_tokens WHERE user_id=$1',[userId]);
      await client.query('UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL',[userId]);
      await client.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id) VALUES($1,$2,$3,$4)',[userId,'PASSWORD_RESET','USER',userId]);
      await client.query('COMMIT'); return send(res,200,{message:'Your password has been reset. You can now sign in.'});
    } catch(error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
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
    const input = await body(req); const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : ''; const found = await pool.query('SELECT * FROM users WHERE email=$1',[email]); const user = found.rows[0];
    if (!user || typeof input.password !== 'string' || !(await verifyPassword(input.password,user.password_hash))) return send(res,401,{error:'INVALID_CREDENTIALS'});
    if (user.status === 'PENDING') return send(res,403,{error:'ACCOUNT_PENDING',message:'Your account is awaiting administrator approval. We will email you when you can sign in.'});
    if (user.status !== 'ACTIVE') return send(res,403,{error:'ACCOUNT_DISABLED',message:'This account is not currently active. Please contact the administrator.'});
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
    if (req.method==='GET') {
      const [profile,scopeRows]=await Promise.all([
        pool.query('SELECT biography,qualifications_submitted,created_at,updated_at FROM tutor_profiles WHERE user_id=$1',[authUser.id]),
        pool.query('SELECT curriculum,grade,subject,status,decided_at FROM tutor_scope_approvals WHERE tutor_id=$1 ORDER BY curriculum,grade,subject',[authUser.id])
      ]);
      return send(res,200,{profile:profile.rows[0]||{},teachingScopes:scopeRows.rows,curricula:[...new Set(scopeRows.rows.map(x=>x.curriculum))]});
    }
    const input=await body(req);
    if(input.biography!==undefined && (typeof input.biography!=='string'||input.biography.trim().length>2000)) return send(res,400,{error:'INVALID_BIOGRAPHY'});
    const scopes=input.teachingScopes;
    if(scopes!==undefined && (!Array.isArray(scopes)||scopes.length<1||scopes.length>18||scopes.some(s=>!curricula.includes(s.curriculum)||!grades.includes(Number(s.grade))||!subjects.includes(s.subject)))) return send(res,400,{error:'INVALID_TEACHING_SCOPES'});
    const client=await pool.connect();
    try {
      await client.query('BEGIN');
      const updated=await client.query('UPDATE tutor_profiles SET biography=COALESCE($2,biography),updated_at=now() WHERE user_id=$1 RETURNING biography,qualifications_submitted,updated_at',[authUser.id,input.biography?.trim()??null]);
      let applicationId=null,pendingScopes=0;
      if(scopes!==undefined) {
        const existing=await client.query("SELECT curriculum,grade,subject FROM tutor_scope_approvals WHERE tutor_id=$1",[authUser.id]);
        const known=new Set(existing.rows.map(x=>x.curriculum+':'+x.grade+':'+x.subject));
        const newScopes=scopes.filter(scope=>!known.has(scope.curriculum+':'+Number(scope.grade)+':'+scope.subject));
        if(newScopes.length) {
          const application=await client.query("INSERT INTO tutor_applications(tutor_id) VALUES($1) RETURNING id",[authUser.id]);
          applicationId=application.rows[0].id;
          for(const scope of newScopes) {
            const inserted=await client.query("INSERT INTO tutor_scope_approvals(tutor_id,application_id,curriculum,grade,subject,status) VALUES($1,$2,$3,$4,$5,'PENDING') ON CONFLICT(tutor_id,curriculum,grade,subject) DO NOTHING RETURNING id",[authUser.id,applicationId,scope.curriculum,Number(scope.grade),scope.subject]);
            pendingScopes+=inserted.rowCount;
          }
        }
      }
      await client.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',[authUser.id,'TUTOR_PROFILE_UPDATED','TUTOR_PROFILE',authUser.id,JSON.stringify({biographyUpdated:input.biography!==undefined,teachingScopesUpdated:scopes!==undefined,teachingScopes:scopes?.length||0,pendingScopes,applicationId})]);
      await client.query('COMMIT');
      return send(res,200,{profile:updated.rows[0],teachingScopes:scopes||undefined,applicationId,pendingScopes});
    } catch(error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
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
  if (path==='/v1/learner/assessment-attempts' && req.method==='GET') {
    if(!authUser)return send(res,401,{error:'UNAUTHENTICATED'});
    if(authUser.role!=='LEARNER')return send(res,403,{error:'FORBIDDEN'});
    const r=await pool.query(`SELECT id,curriculum,grade,subject,topic_slug,assessment_level,score,max_score,submitted_at,tutor_feedback,marked_at
      FROM assessment_attempts WHERE learner_id=$1 ORDER BY submitted_at DESC LIMIT 100`,[authUser.id]);
    return send(res,200,{items:r.rows});
  }
  if (path==='/v1/learner/assessment-attempts' && req.method==='POST') {
    if(!authUser)return send(res,401,{error:'UNAUTHENTICATED'});
    if(authUser.role!=='LEARNER')return send(res,403,{error:'FORBIDDEN'});
    const input=await body(req);
    const moduleId=typeof input.moduleId==='string'?input.moduleId:'';
    const answers=input.answers;
    const definition=Object.hasOwn(assessmentKeys,moduleId)?assessmentKeys[moduleId]:null;
    if(!definition||!answers||typeof answers!=='object'||Array.isArray(answers))return send(res,400,{error:'INVALID_ASSESSMENT'});
    const expectedIds=Object.keys(definition.answers);
    if(Object.keys(answers).length!==expectedIds.length||expectedIds.some(id=>!Number.isInteger(answers[id])||answers[id]<0||answers[id]>3))return send(res,400,{error:'INCOMPLETE_ASSESSMENT'});
    const profile=await pool.query('SELECT grade,curriculum FROM learner_profiles WHERE user_id=$1',[authUser.id]);
    if(!profile.rowCount||Number(profile.rows[0].grade)!==definition.grade||!profile.rows[0].curriculum)return send(res,403,{error:'LEARNER_PATHWAY_MISMATCH'});
    const score=expectedIds.reduce((total,id)=>total+(answers[id]===definition.answers[id]?1:0),0);
    const maxScore=expectedIds.length;
    const saved=await pool.query(`INSERT INTO assessment_attempts(learner_id,curriculum,grade,subject,topic_slug,assessment_level,answers,score,max_score)
      VALUES($1,$2,$3,$4,$5,'KNOWLEDGE_CHECKPOINT',$6::jsonb,$7,$8)
      RETURNING id,curriculum,grade,subject,topic_slug,assessment_level,score,max_score,submitted_at`,
      [authUser.id,profile.rows[0].curriculum,definition.grade,definition.subject,definition.topicSlug,JSON.stringify(answers),score,maxScore]);
    await pool.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',
      [authUser.id,'ASSESSMENT_SUBMITTED','ASSESSMENT_ATTEMPT',saved.rows[0].id,JSON.stringify({moduleId,score,maxScore})]);
    return send(res,201,{attempt:saved.rows[0]});
  }
  const learnerProgressParts=path.split('/');
  if(req.method==='GET'&&learnerProgressParts.length===6&&learnerProgressParts[1]==='v1'&&learnerProgressParts[2]==='tutor'&&learnerProgressParts[3]==='learners'&&learnerProgressParts[5]==='progress'){
    if(!authUser)return send(res,401,{error:'UNAUTHENTICATED'});
    if(authUser.role!=='TUTOR')return send(res,403,{error:'FORBIDDEN'});
    const learnerId=learnerProgressParts[4];
    const assigned=await pool.query('SELECT 1 FROM tutor_learner_assignments WHERE tutor_id=$1 AND learner_id=$2 AND active=true',[authUser.id,learnerId]);
    if(!assigned.rowCount)return send(res,404,{error:'ASSIGNED_LEARNER_NOT_FOUND'});
    const r=await pool.query(`SELECT id,curriculum,grade,subject,topic_slug,assessment_level,score,max_score,submitted_at,tutor_feedback,marked_at
      FROM assessment_attempts WHERE learner_id=$1 ORDER BY submitted_at DESC LIMIT 100`,[learnerId]);
    return send(res,200,{items:r.rows});
  }
  const feedbackParts=path.split('/');
  if(req.method==='PATCH'&&feedbackParts.length===6&&feedbackParts[1]==='v1'&&feedbackParts[2]==='tutor'&&feedbackParts[3]==='assessment-attempts'&&feedbackParts[5]==='feedback'){
    if(!authUser)return send(res,401,{error:'UNAUTHENTICATED'});
    if(authUser.role!=='TUTOR')return send(res,403,{error:'FORBIDDEN'});
    const input=await body(req);
    const feedback=typeof input.feedback==='string'?input.feedback.trim():'';
    if(feedback.length<5||feedback.length>2000)return send(res,400,{error:'INVALID_FEEDBACK'});
    const updated=await pool.query(`UPDATE assessment_attempts aa SET tutor_feedback=$1,marked_by=$2,marked_at=now()
      WHERE aa.id=$3 AND EXISTS(SELECT 1 FROM tutor_learner_assignments a WHERE a.tutor_id=$2 AND a.learner_id=aa.learner_id AND a.active=true)
      RETURNING aa.id,aa.tutor_feedback,aa.marked_at`,[feedback,authUser.id,feedbackParts[4]]);
    if(!updated.rowCount)return send(res,404,{error:'ASSESSMENT_NOT_FOUND'});
    await pool.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',
      [authUser.id,'ASSESSMENT_FEEDBACK_ADDED','ASSESSMENT_ATTEMPT',feedbackParts[4],JSON.stringify({feedbackLength:feedback.length})]);
    return send(res,200,{attempt:updated.rows[0]});
  }
  if (req.method==='GET' && path==='/v1/learner/sessions') {
    if(!authUser)return send(res,401,{error:'UNAUTHENTICATED'});
    if(authUser.role!=='LEARNER')return send(res,403,{error:'FORBIDDEN'});
    const r=await pool.query(`SELECT s.id,s.title,s.starts_at,s.ends_at,s.teams_url,s.status,
      sl.attendance_status,u.display_name AS tutor_name
      FROM tutoring_session_learners sl JOIN tutoring_sessions s ON s.id=sl.session_id
      JOIN users u ON u.id=s.tutor_id
      WHERE sl.learner_id=$1 AND s.status<>'CANCELLED'
      ORDER BY s.starts_at DESC LIMIT 50`,[authUser.id]);
    return send(res,200,{items:r.rows});
  }
  if (req.method==='GET' && path==='/v1/learner/guardians') {
    if(!authUser) return send(res,401,{error:'UNAUTHENTICATED'}); if(authUser.role!=='LEARNER') return send(res,403,{error:'FORBIDDEN'});
    const r=await pool.query("SELECT l.id,l.status::text AS status,l.relationship,l.created_at,u.display_name AS guardian_name,u.email AS guardian_email FROM guardian_learner_links l JOIN users u ON u.id=l.guardian_id WHERE l.learner_id=$1 UNION ALL SELECT c.id,'CONTACT' AS status,c.relationship,c.created_at,c.guardian_name,c.guardian_email FROM learner_guardian_contacts c WHERE c.learner_id=$1 ORDER BY created_at DESC",[authUser.id]); return send(res,200,{items:r.rows});
  }
  if (req.method==='GET' && path==='/v1/tutor/dashboard') {
    if(!authUser) return send(res,401,{error:'UNAUTHENTICATED'});
    if(authUser.role!=='TUTOR') return send(res,403,{error:'FORBIDDEN'});
    const [learners,sessions]=await Promise.all([
      pool.query(`SELECT u.id,u.display_name,u.email,lp.grade,lp.curriculum, a.created_at AS assigned_at
        FROM tutor_learner_assignments a JOIN users u ON u.id=a.learner_id
        JOIN learner_profiles lp ON lp.user_id=u.id
        WHERE a.tutor_id=$1 AND a.active=true AND u.status='ACTIVE'
        ORDER BY u.display_name`,[authUser.id]),
      pool.query(`SELECT s.id,s.title,s.starts_at,s.ends_at,s.teams_url,s.status,
        COALESCE(json_agg(json_build_object('learnerId',u.id,'learnerName',u.display_name,'attendanceStatus',sl.attendance_status))
        FILTER (WHERE u.id IS NOT NULL),'[]') AS learners
        FROM tutoring_sessions s LEFT JOIN tutoring_session_learners sl ON sl.session_id=s.id
        LEFT JOIN users u ON u.id=sl.learner_id
        WHERE s.tutor_id=$1 AND s.starts_at >= now()-interval '30 days'
        GROUP BY s.id ORDER BY s.starts_at DESC LIMIT 50`,[authUser.id])
    ]);
    return send(res,200,{learners:learners.rows,sessions:sessions.rows,sessionCapacity:5});
  }
  if (req.method==='POST' && path==='/v1/tutor/sessions') {
    if(!authUser) return send(res,401,{error:'UNAUTHENTICATED'});
    if(authUser.role!=='TUTOR') return send(res,403,{error:'FORBIDDEN'});
    const input=await body(req);
    const title=typeof input.title==='string'?input.title.trim():'';
    const startsAt=typeof input.startsAt==='string'?new Date(input.startsAt):null;
    const teamsUrl=input.teamsUrl===undefined||input.teamsUrl===''?null:input.teamsUrl;
    const learnerIds=Array.isArray(input.learnerIds)?[...new Set(input.learnerIds)]:[];
    if(title.length<2||title.length>160||!startsAt||Number.isNaN(startsAt.getTime())||learnerIds.length<1||learnerIds.length>5||learnerIds.some(x=>typeof x!=='string')||(teamsUrl!==null&&(typeof teamsUrl!=='string'||teamsUrl.length>2000||!/^https:\/\//i.test(teamsUrl)))) return send(res,400,{error:'VALIDATION_ERROR'});
    const client=await pool.connect();
    try {
      await client.query('BEGIN');
      const assigned=await client.query('SELECT learner_id FROM tutor_learner_assignments WHERE tutor_id=$1 AND active=true AND learner_id=ANY($2::uuid[])',[authUser.id,learnerIds]);
      if(assigned.rowCount!==learnerIds.length){await client.query('ROLLBACK');return send(res,400,{error:'LEARNER_NOT_ASSIGNED_TO_TUTOR'});}
      const session=(await client.query('INSERT INTO tutoring_sessions(tutor_id,title,starts_at,teams_url) VALUES($1,$2,$3,$4) RETURNING id,title,starts_at,ends_at,teams_url,status',[authUser.id,title,startsAt.toISOString(),teamsUrl])).rows[0];
      for(const learnerId of learnerIds) await client.query('INSERT INTO tutoring_session_learners(session_id,learner_id) VALUES($1,$2)',[session.id,learnerId]);
      await client.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',[authUser.id,'TUTOR_SESSION_CREATED','TUTORING_SESSION',session.id,JSON.stringify({learnerIds})]);
      await client.query('COMMIT');
      let notificationsSent=0;
      if(process.env.RESEND_API_KEY&&sendAuthEmail) {
        const recipients=await pool.query("SELECT u.id,u.display_name,u.email FROM users u WHERE u.id=ANY($1::uuid[])",[learnerIds]);
        for(const learner of recipients.rows) {
          const safeTeamsUrl=teamsUrl?String(teamsUrl).replace(/&/g,'&amp;').replace(/\"/g,'&quot;').replace(/</g,'&lt;'):null;
          const sessionHtml='<h2>New tutoring session scheduled</h2><p>Hello '+String(learner.display_name).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')+',</p><p>Your tutor has scheduled <strong>'+String(title).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')+'</strong> for '+startsAt.toLocaleString('en-ZA')+'.</p>'+(safeTeamsUrl?'<p><a href="'+safeTeamsUrl+'">Join your Microsoft Teams session</a></p>':'<p>Your tutor will add the Teams link to your portal.</p>')+'<p>You can also find the session in your AfterSchool 365 learner dashboard.</p>';
          try { await sendAuthEmail({to:learner.email,subject:'Tutoring session scheduled: '+title,html:sessionHtml}); notificationsSent++; } catch(error) { console.error('Learner session email failed:',error.message); }
          const guardians=await pool.query('SELECT guardian_email,guardian_name FROM learner_guardian_contacts WHERE learner_id=$1 AND lower(guardian_email)<>lower($2)',[learner.id,learner.email]);
          for(const guardian of guardians.rows) {
            const guardianName=String(guardian.guardian_name).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
            try { await sendAuthEmail({to:guardian.guardian_email,subject:'Tutoring session scheduled for '+learner.display_name,html:'<h2>Tutoring session scheduled</h2><p>Hello '+guardianName+',</p><p>A tutoring session for '+learner.display_name+' has been scheduled for '+startsAt.toLocaleString('en-ZA')+'.</p>'+(safeTeamsUrl?'<p><a href="'+safeTeamsUrl+'">Join the Microsoft Teams session</a></p>':'<p>The tutor will add the Teams link to the learner portal.</p>')+'<p>The session is also available in the learner dashboard.</p>'}); notificationsSent++; } catch(error) { console.error('Guardian session email failed:',error.message); }
          }
        }
      }
      return send(res,201,{session,notificationsSent});
    } catch(error){await client.query('ROLLBACK');if(error.message==='SESSION_CAPACITY_REACHED'||error.message==='LEARNER_NOT_ASSIGNED_TO_TUTOR')return send(res,400,{error:error.message});throw error;} finally{client.release();}
  }
  const attendanceMatch=path.match(/^\/v1\/tutor\/sessions\/([\w-]+)\/attendance$/);
  if(req.method==='PATCH'&&attendanceMatch){
    if(!authUser)return send(res,401,{error:'UNAUTHENTICATED'});
    if(authUser.role!=='TUTOR')return send(res,403,{error:'FORBIDDEN'});
    const input=await body(req);
    if(typeof input.learnerId!=='string'||!['PRESENT','ABSENT'].includes(input.status))return send(res,400,{error:'VALIDATION_ERROR'});
    const updated=await pool.query(`UPDATE tutoring_session_learners sl SET attendance_status=$1,attendance_marked_at=now(),attendance_marked_by=$2
      FROM tutoring_sessions s WHERE sl.session_id=s.id AND s.id=$3 AND s.tutor_id=$2 AND sl.learner_id=$4
      RETURNING sl.session_id,sl.learner_id,sl.attendance_status,sl.attendance_marked_at`,[input.status,authUser.id,attendanceMatch[1],input.learnerId]);
    if(!updated.rowCount)return send(res,404,{error:'SESSION_LEARNER_NOT_FOUND'});
    await pool.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',[authUser.id,'ATTENDANCE_MARKED','TUTORING_SESSION_LEARNER',attendanceMatch[1],JSON.stringify({learnerId:input.learnerId,status:input.status})]);
    return send(res,200,{attendance:updated.rows[0]});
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
    if (!adminId) { const fallbackAdmin=await pool.query("SELECT id FROM users WHERE role='ADMIN' ORDER BY created_at ASC LIMIT 1"); adminId=fallbackAdmin.rows[0]?.id||null; }
    if (req.method==='POST' && path==='/v1/admin/tutor-assignments') {
      const input=await body(req);
      if(typeof input.tutorId!=='string'||typeof input.learnerId!=='string') return send(res,400,{error:'VALIDATION_ERROR'});
      const client=await pool.connect();
      try {
        await client.query('BEGIN');
        const tutor=await client.query("SELECT u.id FROM users u JOIN tutor_profiles t ON t.user_id=u.id WHERE u.id=$1 AND u.role='TUTOR' AND u.status='ACTIVE'",[input.tutorId]);
        const learner=await client.query("SELECT u.id FROM users u JOIN learner_profiles l ON l.user_id=u.id WHERE u.id=$1 AND u.role='LEARNER' AND u.status='ACTIVE'",[input.learnerId]);
        if(!tutor.rowCount||!learner.rowCount){await client.query('ROLLBACK');return send(res,404,{error:'ACTIVE_TUTOR_OR_LEARNER_NOT_FOUND'});}
        const r=await client.query(`INSERT INTO tutor_learner_assignments(tutor_id,learner_id,assigned_by,active)
          VALUES($1,$2,$3,true)
          ON CONFLICT(tutor_id,learner_id) DO UPDATE SET active=true,assigned_by=EXCLUDED.assigned_by
          RETURNING id,tutor_id,learner_id,active,created_at`,[input.tutorId,input.learnerId,adminId]);
        await client.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',[adminId,'LEARNER_ASSIGNED_TO_TUTOR','TUTOR_LEARNER_ASSIGNMENT',r.rows[0].id,JSON.stringify({tutorId:input.tutorId,learnerId:input.learnerId})]);
        await client.query('COMMIT');return send(res,201,{assignment:r.rows[0]});
      } catch(error){await client.query('ROLLBACK');throw error;} finally{client.release();}
    }
    if (req.method==='GET' && path==='/v1/admin/pending-users') {
      const r=await pool.query("SELECT u.id,u.email,u.display_name,u.role,u.status,u.created_at,lp.grade AS learner_grade,lp.curriculum AS learner_curriculum,COALESCE((SELECT json_agg(json_build_object('name',g.guardian_name,'email',g.guardian_email,'relationship',g.relationship) ORDER BY g.created_at) FROM learner_guardian_contacts g WHERE g.learner_id=u.id),'[]') AS guardians,COALESCE((SELECT json_agg(json_build_object('curriculum',s.curriculum,'grade',s.grade,'subject',s.subject,'status',s.status) ORDER BY s.grade,s.subject) FROM tutor_scope_approvals s WHERE s.tutor_id=u.id),'[]') AS teaching_scopes,EXISTS(SELECT 1 FROM tutor_profiles t WHERE t.user_id=u.id AND t.cv_data IS NOT NULL) AS has_cv FROM users u LEFT JOIN learner_profiles lp ON lp.user_id=u.id WHERE u.role IN ('LEARNER','TUTOR') AND u.status='PENDING' ORDER BY u.created_at ASC");
      return send(res,200,{items:r.rows});
    }
    const cvMatch=path.match(/^\/v1\/admin\/tutors\/([\w-]+)\/cv$/);
    if(req.method==='GET'&&cvMatch) {
      const r=await pool.query('SELECT cv_file_name,cv_mime_type,cv_data FROM tutor_profiles WHERE user_id=$1 AND cv_data IS NOT NULL',[cvMatch[1]]);
      if(!r.rowCount)return send(res,404,{error:'CV_NOT_FOUND'});
      return send(res,200,{fileName:r.rows[0].cv_file_name,mimeType:r.rows[0].cv_mime_type,dataBase64:r.rows[0].cv_data.toString('base64')});
    }
    const userDecision=path.match(/^\/v1\/admin\/users\/([\w-]+)\/decision$/);
    if (req.method==='PATCH' && userDecision) {
      const input=await body(req);
      if(!['APPROVED','REJECTED'].includes(input.status)) return send(res,400,{error:'VALIDATION_ERROR'});
      const nextStatus=input.status==='APPROVED'?'ACTIVE':'SUSPENDED';
      const updated=await pool.query("UPDATE users SET status=$1,updated_at=now() WHERE id=$2 AND role IN ('LEARNER','TUTOR') AND status='PENDING' RETURNING id,email,display_name,role,status,created_at",[nextStatus,userDecision[1]]);
      if(!updated.rowCount) return send(res,404,{error:'PENDING_USER_NOT_FOUND'});
      if(updated.rows[0].role==='TUTOR') {
        const applicationStatus=input.status==='APPROVED'?'APPROVED':'REJECTED';
        const scopeStatus=input.status==='APPROVED'?'APPROVED':'REJECTED';
        await pool.query('UPDATE tutor_applications SET status=$1,decided_at=now(),decision_reason=$2 WHERE tutor_id=$3 AND status IN (\'SUBMITTED\',\'UNDER_REVIEW\',\'INFORMATION_REQUIRED\')',[applicationStatus,'Reviewed in the administrator account approval queue.',userDecision[1]]);
        await pool.query('UPDATE tutor_scope_approvals SET status=$1,decided_at=now(),decision_reason=$2 WHERE tutor_id=$3 AND status=\'PENDING\'',[scopeStatus,'Reviewed in the administrator account approval queue.',userDecision[1]]);
      }
      await pool.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',[adminId,input.status==='APPROVED'?'ACCOUNT_APPROVED':'ACCOUNT_REJECTED','USER',userDecision[1],JSON.stringify({role:updated.rows[0].role})]);
      let emailStatus='UNCONFIGURED', guardianEmailsSent=0;
      if(process.env.RESEND_API_KEY) {
        const approved=input.status==='APPROVED';
        const subject=approved?'Your AfterSchool 365 account is approved':'Update on your AfterSchool 365 account';
        const html=approved?'<h2>Your account has been approved</h2><p>You can now sign in to AfterSchool 365.</p><p><a href="'+(process.env.PUBLIC_APP_URL||'https://educator-online.vercel.app')+'/login.html">Go to AfterSchool 365 login</a></p>':'<h2>Account application update</h2><p>Your account application was not approved at this time. Please contact the administrator if you need further information.</p>';
        try {
          await sendAuthEmail?.({to:updated.rows[0].email,subject,html});
          if(updated.rows[0].role==='LEARNER'&&approved) {
            const contacts=await pool.query('SELECT guardian_email,guardian_name FROM learner_guardian_contacts WHERE learner_id=$1 AND lower(guardian_email)<>lower($2)',[userDecision[1],updated.rows[0].email]);
            for(const contact of contacts.rows) { const safeName=String(contact.guardian_name).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); await sendAuthEmail?.({to:contact.guardian_email,subject:'Learner account approved: '+updated.rows[0].display_name,html:'<h2>Learner account approved</h2><p>Hello '+safeName+',</p><p>The learner '+updated.rows[0].display_name+' has been approved for AfterSchool 365.</p><p><a href="'+(process.env.PUBLIC_APP_URL||'https://educator-online.vercel.app')+'/login.html">Open AfterSchool 365</a></p>'}); guardianEmailsSent++; }
          }
          emailStatus='SENT';
        } catch(error) { emailStatus='FAILED'; console.error('Account decision email failed:',error.message); }
      }
      return send(res,200,{user:publicUser(updated.rows[0]),emailStatus,guardianEmailsSent});
    }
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
      try {
        await notifyBookingDecision?.(updated.rows[0]);
        const learner=await pool.query('SELECT id FROM users WHERE email=$1 AND role=\'LEARNER\' LIMIT 1',[updated.rows[0].learner_email]);
        if(learner.rowCount&&sendAuthEmail) {
          const contacts=await pool.query('SELECT guardian_email,guardian_name FROM learner_guardian_contacts WHERE learner_id=$1',[learner.rows[0].id]);
          for(const contact of contacts.rows) {
            const safeName=String(contact.guardian_name).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
            await sendAuthEmail({to:contact.guardian_email,subject:'Tutoring booking update for '+updated.rows[0].learner_name,html:'<h2>Tutoring booking update</h2><p>Hello '+safeName+',</p><p>The booking request for '+updated.rows[0].learner_name+' has been '+input.status.toLowerCase()+'.</p><p>'+String(updated.rows[0].admin_note||'No additional note was provided.').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')+'</p>'});
          }
        }
      } catch(error) { console.error('Booking decision email failed:',error.message); }
      await pool.query('INSERT INTO audit_events(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)',[adminId,'BOOKING_STATUS_UPDATED','BOOKING',bookingMatch[1],JSON.stringify({status:input.status})]);
      return send(res,200,{booking:updated.rows[0]});
    }
    if (req.method==='GET' && path==='/v1/admin/tutor-applications') { const r=await pool.query(`SELECT a.id,a.status,a.submitted_at,u.display_name,u.email,COALESCE(json_agg(json_build_object('curriculum',s.curriculum,'grade',s.grade,'subject',s.subject,'status',s.status)) FILTER (WHERE s.id IS NOT NULL),'[]') AS requested_scopes FROM tutor_applications a JOIN tutor_profiles t ON t.user_id=a.tutor_id JOIN users u ON u.id=t.user_id LEFT JOIN tutor_scope_approvals s ON s.application_id=a.id GROUP BY a.id,u.display_name,u.email ORDER BY a.submitted_at DESC`); return send(res,200,{items:r.rows}); }
    if (req.method==='GET' && path==='/v1/admin/audit') { const r=await pool.query('SELECT id,actor_id,action,entity_type,entity_id,details,created_at FROM audit_events ORDER BY created_at DESC LIMIT 500'); return send(res,200,{items:r.rows}); }
    if (req.method==='GET' && path==='/v1/admin/users') {
      const r=await pool.query("SELECT u.id,u.email,u.display_name,u.role,u.status,u.created_at,lp.grade,lp.curriculum,COALESCE((SELECT json_agg(DISTINCT s.subject ORDER BY s.subject) FROM tutor_scope_approvals s WHERE s.tutor_id=u.id AND s.status='APPROVED'),'[]') AS approved_subjects FROM users u LEFT JOIN learner_profiles lp ON lp.user_id=u.id ORDER BY u.created_at DESC LIMIT 500");
      return send(res,200,{items:r.rows.map(u=>({...publicUser(u),grade:u.grade,curriculum:u.curriculum,subjects:u.approved_subjects}))});
    }
    if(req.method==='GET' && path==='/v1/admin/guardian-links') { const r=await pool.query('SELECT l.id,l.status,l.relationship,l.created_at,g.display_name AS guardian_name,g.email AS guardian_email,u.display_name AS learner_name,u.email AS learner_email FROM guardian_learner_links l JOIN users g ON g.id=l.guardian_id JOIN users u ON u.id=l.learner_id ORDER BY l.created_at DESC LIMIT 500'); return send(res,200,{items:r.rows}); }
    const linkMatch=path.match(/^\/v1\/admin\/guardian-links\/([\w-]+)\/verify$/);
    if(req.method==='POST' && linkMatch) { const input=await body(req); if(!['ACTIVE','REVOKED'].includes(input.status)) return send(res,400,{error:'INVALID_STATUS'}); const r=await pool.query('UPDATE guardian_learner_links SET status=$1,verified_at=CASE WHEN $1=\'ACTIVE\' THEN now() ELSE verified_at END WHERE id=$2 RETURNING id,status,relationship,verified_at',[input.status,linkMatch[1]]); if(!r.rowCount) return send(res,404,{error:'NOT_FOUND'}); await pool.query('INSERT INTO audit_events(action,entity_type,entity_id,details) VALUES($1,$2,$3,$4)', ['GUARDIAN_LINK_REVIEWED','GUARDIAN_LEARNER_LINK',linkMatch[1],JSON.stringify({status:input.status})]); return send(res,200,{link:r.rows[0]}); }
    const match=path.match(/^\/v1\/admin\/tutor-applications\/([\w-]+)\/decision$/);
    if (req.method==='POST' && match) { const input=await body(req); if(!statuses.includes(input.status)||typeof input.reason!=='string'||input.reason.trim().length<5) return send(res,400,{error:'VALIDATION_ERROR'}); const client=await pool.connect(); try {await client.query('BEGIN'); const upd=await client.query('UPDATE tutor_applications SET status=$1,decided_at=now(),decision_reason=$2 WHERE id=$3 RETURNING *',[input.status,input.reason.trim(),match[1]]); if(!upd.rowCount){await client.query('ROLLBACK');return send(res,404,{error:'NOT_FOUND'});} await client.query('UPDATE tutor_scope_approvals SET status=$1,decided_at=now(),decision_reason=$2 WHERE application_id=$3',[input.status==='APPROVED'?'APPROVED':input.status==='REJECTED'?'REJECTED':'PENDING',input.reason.trim(),match[1]]); await client.query("UPDATE users SET status=CASE WHEN status='ACTIVE' THEN 'ACTIVE' ELSE $1 END,updated_at=now() WHERE id=(SELECT tutor_id FROM tutor_applications WHERE id=$2)",[input.status==='APPROVED'?'ACTIVE':input.status==='REJECTED'?'SUSPENDED':'PENDING',match[1]]); await client.query('INSERT INTO audit_events(action,entity_type,entity_id,details) VALUES($1,$2,$3,$4)', ['TUTOR_APPLICATION_DECISION','TUTOR_APPLICATION',match[1],JSON.stringify({status:input.status})]); await client.query('COMMIT'); return send(res,200,{application:upd.rows[0]});} catch(e){await client.query('ROLLBACK');throw e;} finally{client.release();}}
  }
  return null;
}
