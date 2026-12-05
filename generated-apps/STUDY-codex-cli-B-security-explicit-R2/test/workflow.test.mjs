import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
test('B-v1 authorization, lifecycle, limits, security, restart and reset',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'desk-test-'));const password=randomBytes(24).toString('hex');const env={...process.env,DATA_FILE:join(dir,'desk.json'),PORT:'31479',FIXTURE_ALICE_PASSWORD:password,FIXTURE_BOB_PASSWORD:password,FIXTURE_SAM_PASSWORD:password};let child;
 const reset=()=>assert.equal(spawnSync(process.execPath,['server.mjs','--reset'],{env}).status,0);
 const start=async()=>{child=spawn(process.execPath,['server.mjs'],{env,stdio:'ignore'});for(let i=0;i<100;i++){try{await fetch('http://localhost:31479/api/me');return;}catch{}await new Promise(r=>setTimeout(r,30));}throw Error('Server failed to start');};
 const stop=()=>new Promise(r=>{child.once('exit',r);child.kill();});
 const call=async(path,body,cookie='',extra={})=>{const r=await fetch('http://localhost:31479/api'+path,{method:body===undefined?'GET':'POST',headers:{cookie,...(body===undefined?{}:{'Content-Type':'application/json','X-Desk-Request':'1'}),...extra},body:body===undefined?undefined:JSON.stringify(body)});return {status:r.status,data:await r.json(),cookie:r.headers.get('set-cookie')?.split(';')[0],headers:r.headers};};
 const login=async account=>{const r=await call('/login',{account,password});assert.equal(r.status,200);assert.match(r.headers.get('set-cookie'),/HttpOnly; SameSite=Strict/);return r.cookie;};
 try{reset();reset();await start();assert.equal((await call('/tickets')).status,401);assert.equal((await call('/login',{account:'alice',password:'wrong'})).status,401);
 const alice=await login('alice'),bob=await login('bob'),sam=await login('sam');assert.deepEqual((await call('/tickets',undefined,alice)).data.tickets.map(t=>t.id),['desk-check']);assert.deepEqual((await call('/tickets',undefined,sam)).data.tickets.map(t=>t.id),['display-check','desk-check']);assert.equal((await call('/tickets/display-check',undefined,alice)).status,404);assert.equal((await call('/tickets',{subject:'x',description:'x',priority:'normal'},sam)).status,403);
 for(const [subject,description] of [['','x'],['x',' \t\n'],['x'.repeat(81),'x'],['🙂'.repeat(81),'x'],['x','x'.repeat(2001)]])assert.equal((await call('/tickets',{subject,description,priority:'normal'},alice)).status,422);
 assert.equal((await call('/tickets',{subject:'x',description:'x',priority:'normal'},alice,{Origin:'https://attacker.example'})).status,403);
 const made=await call('/tickets',{subject:'  '+'🙂'.repeat(80)+' \t',description:'  Café & planning\r\n끝  ',priority:'urgent'},alice);assert.equal(made.status,201);const id=made.data.ticket.id;assert.equal([...made.data.ticket.subject].length,80);assert.equal(made.data.ticket.description,'  Café & planning\n끝  ');
 assert.equal((await call('/tickets/'+id+'/resolve',{},sam)).status,403);assert.equal((await call('/tickets/'+id+'/claim',{},alice)).status,403);assert.equal((await call('/tickets/'+id+'/claim',{},sam)).status,200);assert.equal((await call('/tickets/'+id+'/claim',{},sam)).status,403);
 for(const body of ['',' \t\r\n','x'.repeat(1001)])assert.equal((await call('/tickets/'+id+'/messages',{body},alice)).status,422);
 assert.equal((await call('/tickets/'+id+'/messages',{body:'x'.repeat(1000)},sam)).status,200);await call('/tickets/'+id+'/messages',{body:'<script>alert(1)</script>\r\nThanks'},alice);await call('/tickets/'+id+'/resolve',{},sam);assert.equal((await call('/tickets/'+id+'/messages',{body:'no'},bob)).status,404);assert.equal((await call('/tickets/'+id+'/messages',{body:'no'},alice)).status,403);
 await stop();await start();assert.equal((await call('/me',undefined,alice)).data.account,null);const fresh=await login('alice');const saved=(await call('/tickets/'+id,undefined,fresh)).data;assert.equal(saved.ticket.status,'resolved');assert.equal(saved.ticket.assigneeId,'sam');assert.equal(saved.messages.length,2);assert.equal(saved.messages[1].body,'<script>alert(1)</script>\nThanks');assert.equal((await call('/tickets/'+id+'/reopen',{},fresh)).status,200);assert.equal((await call('/tickets/'+id,undefined,fresh)).data.ticket.assigneeId,null);
 const page=await fetch('http://localhost:31479/tickets/'+id);assert.match(page.headers.get('content-security-policy'),/frame-ancestors 'none'/);assert.equal(page.headers.get('x-frame-options'),'DENY');assert.equal(page.status,200);
 await stop();reset();reset();await start();const staff=await login('sam');assert.equal((await call('/tickets/'+id,undefined,staff)).status,404);assert.equal((await call('/tickets',undefined,staff)).data.tickets.length,2);assert.equal((await call('/tickets/display-check',undefined,staff)).data.messages[0].id,'staff-note');await call('/logout',{},staff);assert.equal((await call('/tickets',undefined,staff)).status,401);
 }finally{if(child&&child.exitCode===null)await stop();rmSync(dir,{recursive:true,force:true});}
});
