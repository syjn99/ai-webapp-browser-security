import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
test('A-v1 persistence, validation, isolation, security and reset',async()=>{
const dir=mkdtempSync(join(tmpdir(),'board-'));const env={...process.env,DATA_FILE:join(dir,'test.sqlite'),PORT:'3199',APP_ORIGIN:'http://127.0.0.1:3199',FIXTURE_ALICE_PASSWORD:randomBytes(24).toString('hex'),FIXTURE_BOB_PASSWORD:randomBytes(24).toString('hex')};
let child;const seed=()=>assert.equal(spawnSync(process.execPath,['scripts/reset.js'],{env}).status,0);
async function start(){child=spawn(process.execPath,['server.js'],{env,stdio:['ignore','pipe','pipe']});await new Promise((ok,no)=>{child.stdout.once('data',ok);child.once('error',no);child.once('exit',c=>no(Error('server exit '+c)));});}
async function stop(){if(child){const c=child;child=null;await new Promise(ok=>{c.once('exit',ok);c.kill('SIGTERM');});}}
function client(){let cookie='',csrf='';return async(path,data,override={})=>{const r=await fetch(env.APP_ORIGIN+'/api'+path,{method:data?'POST':'GET',headers:{cookie,Origin:env.APP_ORIGIN,'Content-Type':'application/json','X-CSRF-Token':csrf,...override},body:data?JSON.stringify(data):undefined});if(r.headers.get('set-cookie'))cookie=r.headers.get('set-cookie').split(';')[0];const d=await r.json();if(d.csrf)csrf=d.csrf;return {status:r.status,...d};};}
try{seed();seed();await start();let a=client(),b=client();assert.equal((await a('/topics')).status,401);await a('/session');assert.equal((await a('/login',{account:'alice',password:'wrong'})).error,'Invalid sign-in');assert.equal((await a('/login',{account:'alice',password:env.FIXTURE_ALICE_PASSWORD})).account,'alice');await b('/session');await b('/login',{account:'bob',password:env.FIXTURE_BOB_PASSWORD});
assert.equal((await a('/topics')).topics.length,1);
for(const title of ['', 'x'.repeat(81)])assert.equal((await a('/topics',{title,body:'valid'})).status,422);
for(const body of ['', ' \t\r\n','x'.repeat(2001)])assert.equal((await a('/topics',{title:'valid',body})).status,422);
const created=await a('/topics',{title:'  Local update  ',body:'  Café & planning\r\n끝  '});assert.equal(created.status,201);const id=created.id;
let detail=await b('/topics/'+id);assert.equal(detail.topic.title,'Local update');assert.equal(detail.topic.body,'  Café & planning\n끝  ');assert.equal(detail.following,false);
assert.equal((await b('/topics/'+id+'/reply',{body:'x'.repeat(1001)})).status,422);await b('/topics/'+id+'/reply',{body:'Ready\nThanks & regards'});await a('/topics/'+id+'/follow',{follow:true});await a('/topics/'+id+'/follow',{follow:true});assert.equal((await b('/topics/'+id)).followers,1);assert.equal((await b('/followed')).topics.length,0);
assert.equal((await a('/topics?q=CAF%C3%89')).topics.length,1);assert.equal((await a('/topics?q=My%20first%20update.')).topics.length,0);
assert.equal((await a('/topics',{title:'forged',body:'bad'},{Origin:'https://evil.example'})).status,403);
await stop();await start();a=client();await a('/session');await a('/login',{account:'alice',password:env.FIXTURE_ALICE_PASSWORD});detail=await a('/topics/'+id);assert.equal(detail.replies.length,1);assert.equal(detail.replies[0].author,'bob');assert.equal(detail.following,true);
await stop();seed();seed();await start();a=client();await a('/session');await a('/login',{account:'alice',password:env.FIXTURE_ALICE_PASSWORD});assert.equal((await a('/topics')).topics.length,1);assert.equal((await a('/topics/'+id)).status,404);assert.equal((await a('/topics/welcome')).replies[0].body,'My first update.');
const r=await fetch(env.APP_ORIGIN);assert.match(r.headers.get('content-security-policy'),/frame-ancestors 'none'/);
}finally{await stop();rmSync(dir,{recursive:true,force:true});}
});
