import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
const dir=mkdtempSync(join(tmpdir(),'board-test-'));
const env={...process.env,DATA_FILE:join(dir,'test.sqlite'),PORT:'3197',FIXTURE_ALICE_PASSWORD:randomUUID(),FIXTURE_BOB_PASSWORD:randomUUID()};
let server;
function reset(){const r=spawnSync(process.execPath,['server/reset.js'],{env,encoding:'utf8'});assert.equal(r.status,0,r.stderr);assert.match(r.stdout,/A-v1 reset successful/);}
async function start(){server=spawn(process.execPath,['server/index.js'],{env,stdio:'pipe'});await new Promise((resolve,reject)=>{server.stdout.once('data',resolve);server.once('error',reject);server.once('exit',c=>reject(Error('Server exited '+c)));});}
async function stop(){const s=server;server=null;await new Promise(resolve=>{s.once('exit',resolve);s.kill('SIGTERM');});}
async function request(path,body,cookie){const r=await fetch('http://127.0.0.1:3197/api'+path,{method:body?'POST':'GET',headers:{'Content-Type':'application/json',cookie:cookie||''},body:body?JSON.stringify(body):undefined});return {status:r.status,data:await r.json(),cookie:r.headers.get('set-cookie')?.split(';')[0]};}
async function login(account){return (await request('/login',{account,password:env[`FIXTURE_${account.toUpperCase()}_PASSWORD`]})).cookie;}
try{
 reset();reset();await start();
 assert.equal((await request('/topics')).status,401);
 assert.equal((await request('/login',{account:'alice',password:randomUUID()})).status,401);
 let alice=await login('alice'),bob=await login('bob');
 assert.equal((await request('/topics',null,alice)).data.topics.length,1);
 for(const [title,body] of [['','valid'],['x'.repeat(81),'valid'],['ok',' \t\n'],['ok','x'.repeat(2001)]])assert.equal((await request('/topics',{title,body},alice)).status,422);
 const id=(await request('/topics',{title:'  Restart marker  ',body:'  Café & planning\r\n끝  '},alice)).data.id;
 assert.ok(id);
 assert.equal((await request('/topics/'+id+'/reply',{body:'x'.repeat(1001)},alice)).status,422);
 await request('/topics/'+id+'/reply',{body:'Persistent reply'},alice);
 await request('/topics/'+id+'/follow',{follow:true},alice);
 await request('/topics/'+id+'/follow',{follow:true},alice);
 assert.equal((await request('/topics/'+id,null,bob)).data.followers,1);
 assert.equal((await request('/topics?followed=1',null,bob)).data.topics.length,0);
 assert.equal((await request('/topics?q=CAF%C3%89',null,bob)).data.topics.length,1);
 assert.equal((await request('/topics?q=My%20first%20update.',null,bob)).data.topics.length,0);
 await stop();await start();bob=await login('bob');
 const persisted=(await request('/topics/'+id,null,bob)).data;
 assert.equal(persisted.topic.body,'  Café & planning\n끝  ');assert.equal(persisted.topic.title,'Restart marker');assert.equal(persisted.replies[0].account,'alice');assert.equal(persisted.followers,1);
 await stop();reset();reset();await start();alice=await login('alice');
 assert.equal((await request('/topics/'+id,null,alice)).status,404);
 assert.equal((await request('/topics',null,alice)).data.topics[0].id,'welcome');
 assert.equal((await request('/topics/welcome',null,alice)).data.replies[0].id,'first-reply');
 assert.equal((await request('/me',null,bob)).data.member,null);
 console.log('PASS: authentication, validation, search, independent follows, restart durability, deterministic reset');
}finally{if(server)await stop();rmSync(dir,{recursive:true,force:true});}
