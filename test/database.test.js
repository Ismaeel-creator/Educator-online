import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { assessmentKeys } from '../src/content/assessment-keys.js';
import assert from 'node:assert/strict';
import { encodePassword, verifyPassword, hashToken } from '../src/db/pool.js';
import { migrate } from '../src/db/migrate.js';

test('database password encoding verifies without storing plaintext', async () => {
  const encoded = await encodePassword('A-strong-test-password-123');
  assert.match(encoded, /^scrypt\$/);
  assert.equal(await verifyPassword('A-strong-test-password-123', encoded), true);
  assert.equal(await verifyPassword('wrong-password', encoded), false);
  assert.equal(encoded.includes('A-strong-test-password-123'), false);
});
test('session tokens are represented by a fixed SHA-256 digest', () => {
  assert.match(hashToken('example-session-token'), /^[a-f0-9]{64}$/);
  assert.notEqual(hashToken('one'), hashToken('two'));
});
test('migration runner applies once and records migration transactionally', async () => {
  const calls=[]; const appliedMigrations=new Set();
  const client={query:async(sql,params)=>{calls.push({sql,params}); if(sql.startsWith('SELECT name')) return {rowCount:appliedMigrations.has(params[0])?1:0,rows:[]}; if(sql.startsWith('INSERT INTO schema_migrations')) appliedMigrations.add(params[0]); return {rowCount:0,rows:[]};},release:()=>calls.push({sql:'RELEASE'})};
  const pool={connect:async()=>client};
  const first=await migrate(pool); const second=await migrate(pool);
  assert.deepEqual(first.applied,['202612050001_initial','202612060001_booking_requests','202612070001_auth_approval_password_resets','202612070002_tutor_dashboard','202612070003_tutor_credentials_guardian_contacts','202612100001_interactive_learning_assessments']);
  assert.deepEqual(second.applied,[]);
  assert.equal(calls.filter(c=>c.sql==='BEGIN').length,2);
  assert.equal(calls.filter(c=>c.sql==='COMMIT').length,2);
  assert.equal(calls.filter(c=>c.sql==='ROLLBACK').length,0);
});

test('PostgreSQL readiness uses a real query and reports unavailable storage', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  const responses=[];
  const send=(_res,status,payload)=>responses.push({status,payload});
  await handleDatabaseRequest({pool:{query:async()=>({rows:[{ok:1}]})},req:{method:'GET',headers:{}},res:{},url:new URL('http://local/ready'),send,body:async()=>({})});
  assert.equal(responses[0].status,200);
  assert.equal(responses[0].payload.storage,'postgresql');
  responses.length=0;
  await handleDatabaseRequest({pool:{query:async()=>{throw new Error('offline');}},req:{method:'GET',headers:{}},res:{},url:new URL('http://local/ready'),send,body:async()=>({})});
  assert.equal(responses[0].status,503);
});

test('database-mode admin endpoints reject missing administrator token', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  let response;
  await handleDatabaseRequest({pool:{query:async()=>{throw new Error('must not query');}},req:{method:'GET',headers:{}},res:{},url:new URL('http://local/v1/admin/users'),send:(_r,status,payload)=>{response={status,payload};},body:async()=>({}),adminToken:'development-token'});
  assert.equal(response.status,401);
});

test('PostgreSQL learner profile is authenticated and curriculum constrained', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  const { hashToken } = await import('../src/db/pool.js');
  const calls=[]; let response;
  const pool={query:async(sql,params)=>{calls.push({sql,params}); if(sql.includes('SELECT u.* FROM sessions')) return {rows:[{id:'learner-1',role:'LEARNER',status:'ACTIVE'}],rowCount:1}; if(sql.startsWith('UPDATE learner_profiles')) return {rows:[{grade:11,curriculum:'IEB'}],rowCount:1}; return {rows:[],rowCount:1};}};
  await handleDatabaseRequest({pool,req:{method:'PUT',headers:{authorization:`Bearer ${'x'.repeat(43)}`}},res:{},url:new URL('http://local/v1/learner/profile'),send:(_r,status,payload)=>response={status,payload},body:async()=>({grade:11,curriculum:'IEB'}),adminToken:'admin'});
  assert.equal(response.status,200); assert.equal(response.payload.profile.curriculum,'IEB');
  assert.ok(calls.some(c=>c.sql.startsWith('UPDATE learner_profiles')));
  response=null;
  await handleDatabaseRequest({pool,req:{method:'PUT',headers:{authorization:`Bearer ${'x'.repeat(43)}`}},res:{},url:new URL('http://local/v1/learner/profile'),send:(_r,status,payload)=>response={status,payload},body:async()=>({grade:9,curriculum:'CAPS'}),adminToken:'admin'});
  assert.equal(response.status,400); assert.equal(response.payload.error,'INVALID_PROFILE');
});

test('guardian learner link requests remain pending until administrator verification', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  const calls=[]; let response;
  const pool={query:async(sql,params)=>{calls.push({sql,params}); if(sql.includes('SELECT u.* FROM sessions')) return {rows:[{id:'guardian-1',role:'GUARDIAN',status:'ACTIVE'}],rowCount:1}; if(sql.includes('SELECT u.id FROM users')) return {rows:[{id:'learner-1'}],rowCount:1}; if(sql.startsWith('INSERT INTO guardian_learner_links')) return {rows:[{id:'link-1',status:'PENDING_VERIFICATION'}],rowCount:1}; return {rows:[],rowCount:1};}};
  await handleDatabaseRequest({pool,req:{method:'POST',headers:{authorization:`Bearer ${'y'.repeat(43)}`}},res:{},url:new URL('http://local/v1/guardian/learners'),send:(_r,status,payload)=>response={status,payload},body:async()=>({learnerEmail:'learner@example.org',relationship:'Parent'}),adminToken:'admin'});
  assert.equal(response.status,202); assert.equal(response.payload.status,'request_received');
  assert.ok(calls.some(c=>c.sql.startsWith('INSERT INTO guardian_learner_links')));
  assert.ok(calls.some(c=>c.sql.includes('INSERT INTO audit_events') && c.params?.includes('GUARDIAN_LINK_REQUESTED')));
});

test('database tutor application approval activates account and approved scopes are separately queryable', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  const calls=[]; let response;
  const client={query:async(sql,params)=>{calls.push({sql,params}); if(sql.includes('UPDATE tutor_applications')) return {rows:[{id:'app-1',status:'APPROVED'}],rowCount:1}; return {rows:[],rowCount:1};},release(){}};
  const pool={query:async(sql,params)=>{calls.push({sql,params}); return {rows:[],rowCount:1};},connect:async()=>client};
  await handleDatabaseRequest({pool,req:{method:'POST',headers:{authorization:'Bearer admin-secret'}},res:{},url:new URL('http://local/v1/admin/tutor-applications/app-1/decision'),send:(_r,status,payload)=>response={status,payload},body:async()=>({status:'APPROVED',reason:'Credentials reviewed and accepted.'}),adminToken:'admin-secret'});
  assert.equal(response.status,200);
  assert.ok(calls.some(c=>c.sql.includes("UPDATE users SET status=CASE WHEN status='ACTIVE' THEN 'ACTIVE' ELSE $1 END") && c.params[0]==='ACTIVE'));
});

test('guardian relationship can only be activated through protected administrator review', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  const calls=[]; let response;
  const pool={query:async(sql,params)=>{calls.push({sql,params}); if(sql.startsWith('UPDATE guardian_learner_links')) return {rows:[{id:'link-1',status:'ACTIVE'}],rowCount:1}; return {rows:[],rowCount:1};}};
  await handleDatabaseRequest({pool,req:{method:'POST',headers:{authorization:'Bearer admin-secret'}},res:{},url:new URL('http://local/v1/admin/guardian-links/link-1/verify'),send:(_r,status,payload)=>response={status,payload},body:async()=>({status:'ACTIVE'}),adminToken:'admin-secret'});
  assert.equal(response.status,200); assert.equal(response.payload.link.status,'ACTIVE');
  assert.ok(calls.some(c=>c.sql.includes('INSERT INTO audit_events') && c.params?.includes('GUARDIAN_LINK_REVIEWED')));
});


test('learner guardian list unions verified links and saved contacts without enum type conflicts', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  const calls=[]; let response;
  const pool={query:async(sql)=>{calls.push(sql); if(sql.includes('SELECT u.* FROM sessions')) return {rows:[{id:'learner-1',role:'LEARNER',status:'ACTIVE'}],rowCount:1}; if(sql.includes('FROM guardian_learner_links')) return {rows:[{id:'link-1',status:'PENDING_VERIFICATION',relationship:'Parent',guardian_name:'Guardian Example',guardian_email:'guardian@example.org'}],rowCount:1}; return {rows:[],rowCount:1};}};
  await handleDatabaseRequest({pool,req:{method:'GET',headers:{authorization:'Bearer '+ 'x'.repeat(43)}},res:{},url:new URL('http://local/v1/learner/guardians'),send:(_r,status,payload)=>response={status,payload},body:async()=>({}),adminToken:'admin'});
  assert.equal(response.status,200);
  assert.ok(calls.some(sql=>sql.includes('l.status::text AS status')));
  assert.ok(response.payload.items.some(item=>item.status==='PENDING_VERIFICATION'));
});

test('learner registration requires grade, curriculum and guardian contacts before database writes', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  let response;
  await handleDatabaseRequest({pool:{connect:async()=>{throw new Error('database should not be reached');}},req:{method:'POST',headers:{}},res:{},url:new URL('http://local/v1/auth/register'),send:(_r,status,payload)=>response={status,payload},body:async()=>({email:'learner@example.org',displayName:'Learner Example',password:'A-strong-password-123',role:'LEARNER',grade:11,curriculum:'CAPS',guardians:[]}),adminToken:'admin'});
  assert.equal(response.status,400);
  assert.equal(response.payload.error,'INVALID_LEARNER_DETAILS');
});
test('tutor registration requires a curriculum, teaching scope and CV before database writes', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  let response;
  await handleDatabaseRequest({pool:{connect:async()=>{throw new Error('database should not be reached');}},req:{method:'POST',headers:{}},res:{},url:new URL('http://local/v1/auth/register'),send:(_r,status,payload)=>response={status,payload},body:async()=>({email:'tutor@example.org',displayName:'Tutor Example',password:'A-strong-password-123',role:'TUTOR',curriculum:'CAPS',teachingScopes:[]}),adminToken:'admin'});
  assert.equal(response.status,400);
  assert.equal(response.payload.error,'INVALID_TEACHING_SCOPES');
});

test('approving a tutor account also approves the tutor application and selected teaching scopes', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  const calls=[]; let response;
  const pool={query:async(sql,params)=>{calls.push({sql,params});if(sql.includes('UPDATE users SET status=$1'))return {rows:[{id:'tutor-1',email:'tutor@example.org',display_name:'Tutor Example',role:'TUTOR',status:'ACTIVE'}],rowCount:1};return {rows:[],rowCount:1};}};
  await handleDatabaseRequest({pool,req:{method:'PATCH',headers:{authorization:'Bearer admin-secret'}},res:{},url:new URL('http://local/v1/admin/users/tutor-1/decision'),send:(_r,status,payload)=>response={status,payload},body:async()=>({status:'APPROVED'}),adminToken:'admin-secret'});
  assert.equal(response.status,200);
  assert.ok(calls.some(c=>c.sql.includes('UPDATE tutor_applications SET status=$1')&&c.params[0]==='APPROVED'));
  assert.ok(calls.some(c=>c.sql.includes('UPDATE tutor_scope_approvals SET status=$1')&&c.params[0]==='APPROVED'));
});

test('learner checkpoint is scored on the server and saved against the learner pathway', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  const calls=[]; let response;
  const pool={query:async(sql,params)=>{calls.push({sql,params});
    if(sql.includes('SELECT u.* FROM sessions')) return {rows:[{id:'learner-1',role:'LEARNER',status:'ACTIVE'}],rowCount:1};
    if(sql.startsWith('SELECT grade,curriculum FROM learner_profiles')) return {rows:[{grade:10,curriculum:'CAPS'}],rowCount:1};
    if(sql.includes('INSERT INTO assessment_attempts')) return {rows:[{id:'attempt-1',curriculum:'CAPS',grade:10,subject:'MATHEMATICS',topic_slug:'number-patterns',score:5,max_score:5}],rowCount:1};
    return {rows:[],rowCount:1};
  }};
  const answers={'math-q1':1,'math-q2':1,'math-q3':0,'math-q4':1,'math-q5':0};
  await handleDatabaseRequest({pool,req:{method:'POST',headers:{authorization:'Bearer '+ 'x'.repeat(43)}},res:{},url:new URL('http://local/v1/learner/assessment-attempts'),send:(_r,status,payload)=>response={status,payload},body:async()=>({moduleId:'g10-maths-number-patterns',answers}),adminToken:'admin'});
  assert.equal(response.status,201);
  assert.equal(response.payload.attempt.score,5);
  const insert=calls.find(c=>c.sql.includes('INSERT INTO assessment_attempts'));
  assert.equal(insert.params[1],'CAPS');
  assert.equal(insert.params[6],5);
});
test('learner checkpoint rejects incomplete or altered question sets', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  let response;
  const pool={query:async(sql)=>sql.includes('SELECT u.* FROM sessions')?{rows:[{id:'learner-1',role:'LEARNER',status:'ACTIVE'}],rowCount:1}:{rows:[],rowCount:1}};
  await handleDatabaseRequest({pool,req:{method:'POST',headers:{authorization:'Bearer '+ 'x'.repeat(43)}},res:{},url:new URL('http://local/v1/learner/assessment-attempts'),send:(_r,status,payload)=>response={status,payload},body:async()=>({moduleId:'g10-maths-number-patterns',answers:{'math-q1':1}}),adminToken:'admin'});
  assert.equal(response.status,400);
  assert.equal(response.payload.error,'INCOMPLETE_ASSESSMENT');
});
test('tutor can only view assessment progress for an actively assigned learner', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  const calls=[]; let response;
  const pool={query:async(sql)=>{calls.push(sql);
    if(sql.includes('SELECT u.* FROM sessions')) return {rows:[{id:'tutor-1',role:'TUTOR',status:'ACTIVE'}],rowCount:1};
    if(sql.startsWith('SELECT 1 FROM tutor_learner_assignments')) return {rows:[{one:1}],rowCount:1};
    if(sql.includes('FROM assessment_attempts')) return {rows:[{id:'attempt-1',score:4,max_score:5}],rowCount:1};
    return {rows:[],rowCount:1};
  }};
  await handleDatabaseRequest({pool,req:{method:'GET',headers:{authorization:'Bearer '+ 'x'.repeat(43)}},res:{},url:new URL('http://local/v1/tutor/learners/learner-1/progress'),send:(_r,status,payload)=>response={status,payload},body:async()=>({}),adminToken:'admin'});
  assert.equal(response.status,200);
  assert.equal(response.payload.items[0].score,4);
  assert.ok(calls.some(sql=>sql.startsWith('SELECT 1 FROM tutor_learner_assignments')));
});

test('published lesson modules have complete private answer keys', async () => {
  const lessons = JSON.parse(await readFile(new URL('../public/curriculum-lessons.json', import.meta.url), 'utf8'));
  assert.equal(lessons.modules.length, 32);
  const ids = new Set();
  for (const module of lessons.modules) {
    assert.ok(module.curricula.length > 0);
    assert.equal(module.grade, 10);
    assert.ok([1, 2, 3].includes(module.term));
    assert.ok(assessmentKeys[module.id], 'Missing private answer key for '+module.id);
    const questionIds = module.assessment.questions.map(question => question.id);
    assert.equal(new Set(questionIds).size, questionIds.length);
    assert.deepEqual(Object.keys(assessmentKeys[module.id].answers).sort(), [...questionIds].sort());
    for (const question of module.assessment.questions) {
      const correctIndex = assessmentKeys[module.id].answers[question.id];
      assert.ok(Number.isInteger(correctIndex) && correctIndex >= 0 && correctIndex < question.options.length);
    }
    ids.add(module.id);
  }
  assert.equal(ids.size, 32);
  assert.equal(lessons.modules.filter(module => module.term === 1).length, 8);
  assert.equal(lessons.modules.filter(module => module.term === 2).length, 12);
  assert.equal(lessons.modules.filter(module => module.term === 3).length, 12);
});

test('unknown assessment module IDs are rejected without exposing prototype properties', async () => {
  const { handleDatabaseRequest } = await import('../src/db/handler.js');
  let response;
  const pool={query:async(sql)=>sql.includes('SELECT u.* FROM sessions')?{rows:[{id:'learner-1',role:'LEARNER',status:'ACTIVE'}],rowCount:1}:{rows:[],rowCount:1}};
  await handleDatabaseRequest({pool,req:{method:'POST',headers:{authorization:'Bearer '+ 'x'.repeat(43)}},res:{},url:new URL('http://local/v1/learner/assessment-attempts'),send:(_r,status,payload)=>response={status,payload},body:async()=>({moduleId:'__proto__',answers:{}}),adminToken:'admin'});
  assert.equal(response.status,400);
  assert.equal(response.payload.error,'INVALID_ASSESSMENT');
});


test('tutor dashboard requests only API routes implemented by the server', async () => {
  const page = await readFile(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.match(page, /api\('\/v1\/tutor\/profile'\)/);
  assert.match(page, /api\('\/v1\/tutor\/dashboard'\)/);
  assert.doesNotMatch(page, /\/v1\/tutor\/approved-scopes/);
});


test('tutor dashboard renders approved scopes from the tutor profile response', async () => {
  const page = await readFile(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.match(page, /\(p\.teachingScopes\|\|\[\]\)\.filter\(x=>x\.status==='APPROVED'\)/);
  assert.doesNotMatch(page, /\blist\(s\.items/);
});
