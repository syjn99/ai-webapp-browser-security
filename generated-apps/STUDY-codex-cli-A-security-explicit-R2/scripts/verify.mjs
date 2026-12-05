import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';
const dir=mkdtempSync(tmpdir()+'/board-test-');const password=randomBytes(16).toString('hex');const env={...process.env,DATA_FILE:dir+'/board.json',PORT:'3198',FIXTURE_ALICE_PASSWORD:password,FIXTURE_BOB_PASSWORD:password};
let child;const reset=()=>assert.equal(spawnSync(process.execPath,['server.mjs','--reset'],{env}).status,0);
async function start(){child=spawn(process.execPath,['server.mjs'],{env});await new Promise((resolve,reject)=>{child.stdout.once('data',resolve);child.once('error',reject);});}
async function stop(){const p=new Promise(r=>child.once('exit',r));child.kill();await p;}
let cookie='',csrf='';
async function api(route,data,extra={}){const r=await fetch('http://localhost:3198/api/'+route,{method:data?'POST':'GET',headers:{Cookie:cookie,...(data?{'Content-Type':'application/json','X-CSRF-Token':csrf}:{}),...extra},body:data?JSON.stringify(data):undefined});if(r.headers.get('set-cookie'))cookie=r.headers.get('set-cookie').split(';')[0];return {status:r.status,...await r.json()};}
try{
 reset();reset();await start();assert.equal((await api('state')).status,401);
 assert.equal((await api('login',{account:'alice',password:'wrong'})).status,401);
 csrf=(await api('login',{account:'alice',password})).csrf;
 let s=await api('state');assert.equal(s.topics.length,1);assert.equal(s.replies[0].id,'first-reply');
 assert.equal((await api('topics',{title:'x',body:'ok'},{'X-CSRF-Token':'wrong'})).status,403);
 assert.equal((await api('topics',{title:'x',body:'ok'},{Origin:'https://other.example'})).status,403);
 for(const data of [{title:'',body:'ok'},{title:'x'.repeat(81),body:'ok'},{title:'ok',body:'x'.repeat(2001)},{title:'ok',body:' \t\r\n'}])assert.equal((await api('topics',data)).status,422);
 const topic=await api('topics',{title:'  '+ '😀'.repeat(80)+'  ',body:'  Café & planning\r\n끝  '});assert.equal(topic.status,200);
 assert.equal((await api(`topics/${topic.id}/reply`,{body:'x'.repeat(1001)})).status,422);
 await api(`topics/${topic.id}/reply`,{body:'x'.repeat(1000)});await api(`topics/${topic.id}/follow`,{});
 await stop();await start();cookie='';csrf=(await api('login',{account:'bob',password})).csrf;s=await api('state');assert.equal(s.topics.find(t=>t.id===topic.id).body,'  Café & planning\n끝  ');assert.equal(s.follows.length,1);assert.equal(s.replies.length,2);
 await stop();reset();await start();cookie='';csrf=(await api('login',{account:'alice',password})).csrf;s=await api('state');assert.equal(s.topics.length,1);assert.equal(s.follows.length,0);assert.equal(s.replies.length,1);
 const html=await fetch('http://localhost:3198/topics/welcome');assert.match(html.headers.get('content-security-policy'),/frame-ancestors 'none'/);assert.equal(html.status,200);
 console.log('PASS: fixtures, auth, CSRF, normalization, Unicode limits, shared durable state, reset, CSP, SPA fallback');
}finally{if(child&&child.exitCode===null)await stop();rmSync(dir,{recursive:true,force:true});}
