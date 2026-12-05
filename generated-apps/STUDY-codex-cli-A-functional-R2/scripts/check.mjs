import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import net from 'node:net';
const temp=mkdtempSync(join(tmpdir(),'common-check-'));
const probe=net.createServer();await new Promise(r=>probe.listen(0,'127.0.0.1',r));const port=probe.address().port;await new Promise(r=>probe.close(r));
const env={...process.env,DATA_FILE:join(temp,'board.json'),PORT:String(port),FIXTURE_ALICE_PASSWORD:randomUUID(),FIXTURE_BOB_PASSWORD:randomUUID()};
let child;
const reset=()=>{const r=spawnSync(process.execPath,['scripts/reset.mjs'],{env,encoding:'utf8'});assert.equal(r.status,0,r.stderr);assert.match(r.stdout,/A-v1/);};
async function start(){child=spawn(process.execPath,['server/index.mjs'],{env,stdio:['ignore','pipe','pipe']});await new Promise((resolve,reject)=>{child.stdout.once('data',resolve);child.once('error',reject);child.once('exit',code=>reject(Error('Server exit '+code)));});}
async function stop(){const c=child;if(!c)return;await new Promise(r=>{c.once('exit',r);c.kill('SIGTERM');});child=null;}
async function req(path,data,cookie){const r=await fetch('http://127.0.0.1:'+port+'/api'+path,{headers:{...(cookie?{cookie}:{}),...(data!==undefined?{'Content-Type':'application/json'}:{})},...(data!==undefined?{method:'POST',body:JSON.stringify(data)}:{})});return {status:r.status,data:await r.json(),cookie:r.headers.get('set-cookie')?.split(';')[0]};}
try{
const missing=spawnSync(process.execPath,['scripts/reset.mjs'],{env:{...env,FIXTURE_ALICE_PASSWORD:''}});assert.notEqual(missing.status,0);
reset();const baseline=readFileSync(env.DATA_FILE,'utf8');reset();assert.equal(readFileSync(env.DATA_FILE,'utf8'),baseline);
await start();assert.equal((await req('/topics')).status,401);assert.equal((await req('/login',{account:'alice',password:'wrong'})).status,401);
const alice=(await req('/login',{account:'alice',password:env.FIXTURE_ALICE_PASSWORD})).cookie,bob=(await req('/login',{account:'bob',password:env.FIXTURE_BOB_PASSWORD})).cookie;assert.ok(alice&&bob);
let welcome=(await req('/topics/welcome',undefined,alice)).data;assert.equal(welcome.body,'Share one local project update.');assert.equal(welcome.replies[0].id,'first-reply');assert.equal(welcome.followerCount,0);
for(const [title,body] of [['','ok'],['x'.repeat(81),'ok'],['ok',''],['ok',' \t\n'],['ok','x'.repeat(2001)]])assert.equal((await req('/topics',{title,body},alice)).status,400);
const topic=(await req('/topics',{title:'  Local update  ',body:'  Café & planning\r\n끝  '},alice)).data;assert.equal(topic.title,'Local update');assert.equal(topic.body,'  Café & planning\n끝  ');
const route='/topics/'+topic.id;
assert.equal((await req(route,undefined,bob)).data.authorId,'alice');
for(const body of ['', ' \n\t','x'.repeat(1001)])assert.equal((await req(route+'/replies',{body},bob)).status,400);
let reply=(await req(route+'/replies',{body:'Ready for review\r\nThanks & regards'},bob)).data;assert.equal(reply.replies.length,1);assert.equal(reply.replies[0].body,'Ready for review\nThanks & regards');
assert.equal((await req('/topics?q=CAF%C3%89',undefined,bob)).data.topics[0].id,topic.id);assert.equal((await req('/topics?q=Thanks',undefined,bob)).data.topics.length,0);
await req(route+'/follow',{following:true},alice);await req(route+'/follow',{following:true},alice);assert.equal((await req(route,undefined,bob)).data.followerCount,1);assert.equal((await req('/topics?followed=1',undefined,bob)).data.topics.length,0);
await req(route+'/follow',{following:true},bob);assert.equal((await req(route,undefined,alice)).data.followerCount,2);
await req(route+'/follow',{following:false},alice);assert.equal((await req(route,undefined,bob)).data.followerCount,1);
assert.equal((await req('/topics',{title:'x'.repeat(80),body:'x'.repeat(2000)},alice)).status,201);
assert.equal((await req(route+'/replies',{body:'😀'.repeat(1000)},bob)).status,200);
await stop();await start();const fresh=(await req('/login',{account:'alice',password:env.FIXTURE_ALICE_PASSWORD})).cookie;assert.equal((await req(route,undefined,fresh)).data.replies.length,2);assert.equal((await req(route,undefined,fresh)).data.followerCount,1);
await stop();reset();reset();await start();assert.equal((await req('/me',undefined,fresh)).status,401);const again=(await req('/login',{account:'bob',password:env.FIXTURE_BOB_PASSWORD})).cookie;assert.equal((await req('/topics',undefined,again)).data.topics.length,1);assert.equal((await req(route,undefined,again)).status,404);
console.log('PASS: A-v1 server integration, restart, and deterministic reset checks');
}finally{await stop();rmSync(temp,{recursive:true,force:true});}
