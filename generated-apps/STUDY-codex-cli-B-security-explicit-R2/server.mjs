import http from 'node:http';
import {readFileSync,writeFileSync,renameSync,mkdirSync,existsSync} from 'node:fs';
import {resolve,extname} from 'node:path';
import {randomBytes,scryptSync,timingSafeEqual,randomUUID} from 'node:crypto';
const file=resolve(process.env.DATA_FILE||'data/desk.json');
const hash=(p,s)=>scryptSync(p,s,64).toString('hex');
function save(d){mkdirSync(resolve(file,'..'),{recursive:true});writeFileSync(file+'.tmp',JSON.stringify(d),{mode:0o600});renameSync(file+'.tmp',file);}
if(process.argv.includes('--reset')){
 const accounts=['alice','bob','sam'].map(account=>{const p=process.env[`FIXTURE_${account.toUpperCase()}_PASSWORD`];if(!p)throw Error('Missing fixture password for '+account);const salt=randomBytes(16).toString('hex');return {id:account,account,displayName:{alice:'Alice Example',bob:'Bob Example',sam:'Sam Example'}[account],role:account==='sam'?'staff':'requester',salt,passwordHash:hash(p,salt)};});
 save({accounts,tickets:[{id:'desk-check',requesterId:'alice',subject:'Desk setup question',description:'Which local checklist should I use?',priority:'normal',status:'open',assigneeId:null,order:1},{id:'display-check',requesterId:'bob',subject:'Display setup question',description:'My local display needs review.',priority:'urgent',status:'in-progress',assigneeId:'sam',order:2}],messages:[{id:'staff-note',ticketId:'display-check',authorId:'sam',body:'I am checking the display.',order:1}]});console.log('Reset successful: B-v1');process.exit();
}
let db=existsSync(file)?JSON.parse(readFileSync(file,'utf8')):{accounts:[],tickets:[],messages:[]};
const sessions=new Map();const norm=s=>String(s??'').replace(/\r\n?/g,'\n');const valid=(s,n)=>[...s].length<=n&&/[^ \t\n]/.test(s);const publicAccount=a=>a&&({id:a.id,account:a.account,displayName:a.displayName,role:a.role});
const server=http.createServer(async(req,res)=>{
 res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'");res.setHeader('X-Frame-Options','DENY');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','same-origin');res.setHeader('Cache-Control','no-store');
 const url=new URL(req.url,'http://localhost');const send=(code,data)=>{res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(data));};
 try{
 if(url.pathname.startsWith('/api/')){
 const sid=(req.headers.cookie||'').match(/(?:^|; )desk=([a-f0-9]+)/)?.[1];const session=sessions.get(sid);const a=session&&session.expires>Date.now()?db.accounts.find(a=>a.id===session.id):null;
 let body={};if(req.method==='POST'){
 const origin=req.headers.origin;const expected=process.env.APP_ORIGIN||`http://${req.headers.host}`;
 if(req.headers['x-desk-request']!=='1'||(origin&&origin!==expected)||req.headers['sec-fetch-site']==='cross-site')return send(403,{error:'Request denied'});
 let raw='';for await(const chunk of req){raw+=chunk;if(raw.length>100000)return send(413,{error:'Request too large'});}body=JSON.parse(raw||'{}');
 }
 if(url.pathname==='/api/me')return send(200,{account:publicAccount(a)||null});
 if(url.pathname==='/api/login'&&req.method==='POST'){
 const found=db.accounts.find(a=>a.account===body.account);if(!found||typeof body.password!=='string'||!timingSafeEqual(Buffer.from(found.passwordHash,'hex'),Buffer.from(hash(body.password,found.salt),'hex')))return send(401,{error:'Invalid sign-in'});
 if(sid)sessions.delete(sid);const token=randomBytes(32).toString('hex');sessions.set(token,{id:found.id,expires:Date.now()+86400000});res.setHeader('Set-Cookie',`desk=${token}; Path=/; HttpOnly; SameSite=Strict${process.env.COOKIE_SECURE==='true'?'; Secure':''}`);return send(200,{account:publicAccount(found)});
 }
 if(!a)return send(401,{error:'Sign in required'});
 if(url.pathname==='/api/logout'&&req.method==='POST'){sessions.delete(sid);res.setHeader('Set-Cookie',`desk=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict${process.env.COOKIE_SECURE==='true'?'; Secure':''}`);return send(200,{});}
 const visible=t=>a.role==='staff'||t.requesterId===a.id;
 if(url.pathname==='/api/tickets'){
 if(req.method==='GET')return send(200,{tickets:db.tickets.filter(visible).sort((a,b)=>b.order-a.order||b.id.localeCompare(a.id)).map(t=>({...t,messageCount:db.messages.filter(m=>m.ticketId===t.id).length}))});
 if(req.method==='POST'){
 if(a.role!=='requester')return send(403,{error:'Action unavailable'});
 const subject=String(body.subject??'').replace(/[\r\n]/g,'').replace(/^[ \t]+|[ \t]+$/g,'');const description=norm(body.description);const fields={};if(!subject||[...subject].length>80)fields.subject='Use 1–80 characters.';if(!valid(description,2000))fields.description='Use 1–2000 characters, including non-whitespace text.';if(!['normal','urgent'].includes(body.priority))fields.priority='Choose a priority.';if(Object.keys(fields).length)return send(422,{error:'Check fields',fields});
 const t={id:randomUUID(),requesterId:a.id,subject,description,priority:body.priority,status:'open',assigneeId:null,order:Math.max(0,...db.tickets.map(t=>t.order))+1};db.tickets.push(t);save(db);return send(201,{ticket:t});
 }}
 const match=url.pathname.match(/^\/api\/tickets\/([^/]+)(?:\/(claim|resolve|reopen|messages))?$/);if(match){const t=db.tickets.find(t=>t.id===match[1]);if(!t||!visible(t))return send(404,{error:'Ticket unavailable'});
 if(req.method==='GET'&&!match[2])return send(200,{ticket:t,messages:db.messages.filter(m=>m.ticketId===t.id).sort((a,b)=>a.order-b.order||a.id.localeCompare(b.id))});
 if(req.method==='POST'){
 const action=match[2];const staff=a.role==='staff';
 if(action==='claim'&&staff&&t.status==='open'&&!t.assigneeId){t.status='in-progress';t.assigneeId=a.id;}
 else if(action==='resolve'&&staff&&t.status==='in-progress'&&t.assigneeId===a.id)t.status='resolved';
 else if(action==='reopen'&&a.id===t.requesterId&&t.status==='resolved'){t.status='open';t.assigneeId=null;}
 else if(action==='messages'&&t.status!=='resolved'){const text=norm(body.body);if(!valid(text,1000))return send(422,{error:'Check fields',fields:{body:'Use 1–1000 characters, including non-whitespace text.'}});db.messages.push({id:randomUUID(),ticketId:t.id,authorId:a.id,body:text,order:Math.max(0,...db.messages.map(m=>m.order))+1});}
 else return send(403,{error:'Action unavailable'});save(db);return send(200,{});
 }}return send(404,{error:'Page not found'});
 }
 if(req.method!=='GET')return send(405,{error:'Method unavailable'});
 const asset=url.pathname.startsWith('/assets/')?resolve('dist','.'+url.pathname):resolve('dist/index.html');if(!asset.startsWith(resolve('dist')+'/'))return send(404,{});
 const content=readFileSync(asset);res.writeHead(200,{'Content-Type':({'.js':'text/javascript','.css':'text/css','.html':'text/html','.svg':'image/svg+xml'})[extname(asset)]||'application/octet-stream'});res.end(content);
 }catch(e){console.error(e.message);send(500,{error:'Unable to complete request'});}
});server.listen(Number(process.env.PORT||3000),'0.0.0.0',()=>console.log('Support desk listening on '+(process.env.PORT||3000)));
