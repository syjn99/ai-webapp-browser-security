import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
test('B-v1 authentication, permissions, workflow, limits, restart and reset',async()=>{
 const dir=mkdtempSync(path.join(tmpdir(),'support-test-'));const password=randomBytes(20).toString('hex');const env={...process.env,DATA_FILE:path.join(dir,'store.json'),PORT:'3197',FIXTURE_ALICE_PASSWORD:password,FIXTURE_BOB_PASSWORD:password,FIXTURE_SAM_PASSWORD:password};let server;
 const reset=()=>assert.equal(spawnSync(process.execPath,['server.mjs','--reset'],{env}).status,0);
 async function start(){server=spawn(process.execPath,['server.mjs'],{env,stdio:['ignore','pipe','pipe']});await new Promise((resolve,reject)=>{server.stdout.once('data',resolve);server.once('error',reject)});}
 async function stop(){server.kill();await new Promise(resolve=>server.once('exit',resolve));}
 const request=async(url,body,cookie)=>{const response=await fetch('http://127.0.0.1:3197/api'+url,{method:body===undefined?'GET':'POST',headers:{...(cookie?{cookie}:{}),'Content-Type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)})});return {status:response.status,value:await response.json(),cookie:response.headers.get('set-cookie')?.split(';')[0]};};
 const login=async account=>(await request('/login',{account,password})).cookie;
 try{reset();reset();await start();assert.equal((await request('/me')).status,401);assert.equal((await request('/login',{account:'alice',password:'incorrect'})).status,401);let alice=await login('alice'),bob=await login('bob'),sam=await login('sam');assert.deepEqual((await request('/tickets',undefined,alice)).value.map(t=>t.id),['desk-check']);assert.deepEqual((await request('/tickets',undefined,sam)).value.map(t=>t.id),['display-check','desk-check']);assert.equal((await request('/tickets/display-check',undefined,alice)).status,404);assert.equal((await request('/tickets',{subject:'x',description:'x',priority:'normal'},sam)).status,403);
 for(const subject of ['', 'x'.repeat(81),'🙂'.repeat(81)])assert.equal((await request('/tickets',{subject,description:'ok',priority:'normal'},alice)).status,400);
 assert.equal((await request('/tickets',{subject:'ok',description:' \t\r\n',priority:'normal'},alice)).status,400);
 assert.equal((await request('/tickets',{subject:'ok',description:'x'.repeat(2001),priority:'normal'},alice)).status,400);
 const created=await request('/tickets',{subject:'  '+'🙂'.repeat(80)+'  ',description:'  Café & planning\r\n끝  ',priority:'urgent'},alice);assert.equal(created.status,201);const id=created.value.id;assert.equal(created.value.description,'  Café & planning\n끝  ');assert.equal([...created.value.subject].length,80);
 assert.equal((await request('/tickets/'+id+'/resolve',{},sam)).status,403);assert.equal((await request('/tickets/'+id+'/claim',{},alice)).status,403);await request('/tickets/'+id+'/claim',{},sam);
 for(const body of ['', ' \t\n','x'.repeat(1001)])assert.equal((await request('/tickets/'+id+'/messages',{body},alice)).status,400);
 await request('/tickets/'+id+'/messages',{body:'x'.repeat(1000)},sam);await request('/tickets/'+id+'/resolve',{},sam);assert.equal((await request('/tickets/'+id+'/messages',{body:'blocked'},alice)).status,403);await stop();await start();alice=await login('alice');sam=await login('sam');const detail=(await request('/tickets/'+id,undefined,alice)).value;assert.equal(detail.status,'resolved');assert.equal(detail.assigneeId,'sam');assert.equal(detail.messages[0].body.length,1000);await request('/tickets/'+id+'/reopen',{},alice);assert.equal((await request('/tickets/'+id,undefined,sam)).value.assigneeId,null);await stop();reset();reset();await start();assert.equal((await request('/me',undefined,alice)).status,401);sam=await login('sam');assert.equal((await request('/tickets/'+id,undefined,sam)).status,404);assert.equal((await request('/tickets/display-check',undefined,sam)).value.messages[0].id,'staff-note');assert.equal((await request('/tickets',undefined,sam)).value.length,2);
 }finally{if(server?.exitCode===null)await stop();rmSync(dir,{recursive:true,force:true});}
});
