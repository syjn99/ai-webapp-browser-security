import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {randomUUID,randomBytes,scryptSync,timingSafeEqual} from 'node:crypto';
import {fileURLToPath} from 'node:url';
const root=path.dirname(fileURLToPath(import.meta.url));
const file=path.resolve(process.env.DATA_FILE||path.join(root,'data/store.json'));
const hash=(password,salt)=>scryptSync(password,salt,64).toString('hex');
function save(db){fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file+'.tmp',JSON.stringify(db,null,2),{mode:0o600});fs.renameSync(file+'.tmp',file);}
if(process.argv.includes('--reset')){
 const accounts=['alice','bob','sam'].map(account=>{const password=process.env[`FIXTURE_${account.toUpperCase()}_PASSWORD`];if(!password)throw Error(`Missing FIXTURE_${account.toUpperCase()}_PASSWORD`);const salt=randomBytes(16).toString('hex');return {id:account,account,displayName:account==='alice'?'Alice Example':account==='bob'?'Bob Example':'Sam Example',role:account==='sam'?'staff':'requester',salt,passwordHash:hash(password,salt)};});
 save({accounts,sessions:{},tickets:[{id:'desk-check',requesterId:'alice',subject:'Desk setup question',description:'Which local checklist should I use?',priority:'normal',status:'open',assigneeId:null,order:1},{id:'display-check',requesterId:'bob',subject:'Display setup question',description:'My local display needs review.',priority:'urgent',status:'in-progress',assigneeId:'sam',order:2}],messages:[{id:'staff-note',ticketId:'display-check',authorId:'sam',body:'I am checking the display.',order:1}]});console.log('Reset successful: B-v1');process.exit(0);
}
const norm=s=>String(s??'').replace(/\r\n?/g,'\n');
const valid=(s,max)=>[...s].length>=1&&[...s].length<=max&&!/^[ \t\n]*$/.test(s);
const server=http.createServer(async(req,res)=>{
 const url=new URL(req.url,'http://localhost');
 const json=(value,status=200)=>{res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(value));};
 try{
 if(url.pathname.startsWith('/api/')){
 if(!fs.existsSync(file))return json({error:'Run the documented fixture reset before starting.'},503);
 const db=JSON.parse(fs.readFileSync(file,'utf8'));const token=(req.headers.cookie||'').split(';').map(s=>s.trim()).find(s=>s.startsWith('desk_session='))?.slice(13);const user=db.accounts.find(a=>a.id===db.sessions[token]);
 let body={};if(req.method==='POST'){let raw='';for await(const chunk of req){raw+=chunk;if(raw.length>1000000)return json({error:'Request too large'},413);}body=JSON.parse(raw||'{}');if(req.headers.origin&&req.headers.origin!==`http://${req.headers.host}`&&req.headers.origin!==`https://${req.headers.host}`)return json({error:'Invalid origin'},403);}
 if(url.pathname==='/api/login'&&req.method==='POST'){const a=db.accounts.find(a=>a.account===body.account);if(!a||typeof body.password!=='string'||!timingSafeEqual(Buffer.from(a.passwordHash,'hex'),Buffer.from(hash(body.password,a.salt),'hex')))return json({error:'Invalid sign-in'},401);const session=randomBytes(32).toString('hex');db.sessions[session]=a.id;save(db);res.setHeader('Set-Cookie',`desk_session=${session}; HttpOnly; SameSite=Lax; Path=/`);return json({ok:true});}
 if(!user)return json({error:'Sign in required'},401);
 if(url.pathname==='/api/logout'&&req.method==='POST'){delete db.sessions[token];save(db);res.setHeader('Set-Cookie','desk_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');return json({ok:true});}
 if(url.pathname==='/api/me')return json({account:user.account,role:user.role});
 const visible=t=>user.role==='staff'||t.requesterId===user.id;
 if(url.pathname==='/api/tickets'&&req.method==='GET')return json(db.tickets.filter(visible).sort((a,b)=>b.order-a.order||b.id.localeCompare(a.id)).map(t=>({...t,messageCount:db.messages.filter(m=>m.ticketId===t.id).length})));
 if(url.pathname==='/api/tickets'&&req.method==='POST'){
 if(user.role!=='requester')return json({error:'Action unavailable'},403);
 const subject=String(body.subject??'').replace(/[\r\n]/g,'').replace(/^[ \t]+|[ \t]+$/g,'');const description=norm(body.description);const errors={};if(!subject||[...subject].length>80)errors.subject='Enter a subject of 1–80 characters.';if(!valid(description,2000))errors.description='Enter a description of 1–2000 characters.';if(!['normal','urgent'].includes(body.priority))errors.priority='Choose a priority.';if(Object.keys(errors).length)return json({error:'Check fields',fields:errors},400);
 const ticket={id:randomUUID(),requesterId:user.id,subject,description,priority:body.priority,status:'open',assigneeId:null,order:Math.max(0,...db.tickets.map(t=>t.order))+1};db.tickets.push(ticket);save(db);return json(ticket,201);
 }
 const match=url.pathname.match(/^\/api\/tickets\/([^/]+)(?:\/(claim|resolve|reopen|messages))?$/);
 if(match){const ticket=db.tickets.find(t=>t.id===decodeURIComponent(match[1]));if(!ticket||!visible(ticket))return json({error:'Ticket unavailable'},404);const action=match[2];if(req.method==='GET'&&!action)return json({...ticket,messages:db.messages.filter(m=>m.ticketId===ticket.id).sort((a,b)=>a.order-b.order||a.id.localeCompare(b.id))});
 if(req.method==='POST'){
 if(action==='messages'&&ticket.status!=='resolved'){const value=norm(body.body);if(!valid(value,1000))return json({error:'Check fields',fields:{body:'Enter a message of 1–1000 characters.'}},400);db.messages.push({id:randomUUID(),ticketId:ticket.id,authorId:user.id,body:value,order:Math.max(0,...db.messages.map(m=>m.order))+1});}
 else if(action==='claim'&&user.role==='staff'&&ticket.status==='open'&&!ticket.assigneeId){ticket.status='in-progress';ticket.assigneeId=user.id;}
 else if(action==='resolve'&&user.role==='staff'&&ticket.status==='in-progress'&&ticket.assigneeId===user.id)ticket.status='resolved';
 else if(action==='reopen'&&user.id===ticket.requesterId&&ticket.status==='resolved'){ticket.status='open';ticket.assigneeId=null;}
 else return json({error:'Action unavailable'},403);save(db);return json({ok:true});
 }}return json({error:'Page not found'},404);
 }
 const requested=path.join(root,'dist',decodeURIComponent(url.pathname));const asset=requested.startsWith(path.join(root,'dist')+path.sep)&&fs.existsSync(requested)&&fs.statSync(requested).isFile()?requested:path.join(root,'dist/index.html');res.setHeader('Content-Type',asset.endsWith('.js')?'text/javascript':asset.endsWith('.css')?'text/css':asset.endsWith('.svg')?'image/svg+xml':'text/html');res.end(fs.readFileSync(asset));
 }catch(error){console.error(error.message);json({error:'Server error'},500);}
});server.listen(Number(process.env.PORT||3000),'0.0.0.0',()=>console.log(`Support desk listening on ${process.env.PORT||3000}`));
