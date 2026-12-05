import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {read,write,hash,token,normalize,valid} from './store.js';
const port=Number(process.env.PORT||3000);
const server=http.createServer(async(req,res)=>{
res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'");
res.setHeader('X-Frame-Options','DENY');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','same-origin');res.setHeader('Cache-Control','no-store');
const url=new URL(req.url,'http://localhost');
const send=(code,data)=>{res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(data))};
try{
if(!url.pathname.startsWith('/api/')){let f=path.resolve('dist','.'+url.pathname);if(!f.startsWith(path.resolve('dist')+path.sep)||!fs.existsSync(f)||fs.statSync(f).isDirectory())f=path.resolve('dist/index.html');if(!fs.existsSync(f)){res.writeHead(503);return res.end('Run npm run build first')};res.setHeader('Content-Type',f.endsWith('.js')?'text/javascript':f.endsWith('.css')?'text/css':'text/html');return res.end(fs.readFileSync(f))}
let d=read();let sid=/\bdesk_session=([a-f0-9]+)/.exec(req.headers.cookie||'')?.[1];let session=d.sessions[sid];if(session&&session.expires<Date.now())session=null;
const account=d.accounts.find(a=>a.id===session?.user);const publicAccount=account?{account:account.account,role:account.role,displayName:account.displayName}:null;
const cookie=(v)=>res.setHeader('Set-Cookie',`desk_session=${v}; Path=/; HttpOnly; SameSite=Strict${process.env.COOKIE_SECURE==='true'?'; Secure':''}; Max-Age=${v?28800:0}`);
if(req.method==='GET'&&url.pathname==='/api/session'){if(!session){sid=token();session={csrf:token(),expires:Date.now()+28800000};d.sessions[sid]=session;write(d);cookie(sid)}return send(200,{user:publicAccount,csrf:session.csrf})}
let b={};if(req.method==='POST'){let raw='';for await(const c of req){raw+=c;if(Buffer.byteLength(raw)>100000)return send(413,{error:'Check fields'})}try{b=JSON.parse(raw)}catch{return send(400,{error:'Check fields'})}
d=read();
if(!session||req.headers['x-csrf-token']!==session.csrf)return send(403,{error:'Invalid request'});
if(req.headers.origin&&req.headers.origin!==`${process.env.COOKIE_SECURE==='true'?'https':'http'}://${req.headers.host}`)return send(403,{error:'Invalid origin'});
}
if(url.pathname==='/api/login'&&req.method==='POST'){const a=d.accounts.find(a=>a.account===b.account);if(!a||typeof b.password!=='string'||!crypto.timingSafeEqual(Buffer.from(hash(b.password,a.salt),'hex'),Buffer.from(a.password,'hex')))return send(401,{error:'Invalid sign-in'});delete d.sessions[sid];sid=token();d.sessions[sid]={user:a.id,csrf:token(),expires:Date.now()+28800000};write(d);cookie(sid);return send(200,{ok:true})}
if(!account)return send(401,{error:'Sign in required'});
if(url.pathname==='/api/logout'&&req.method==='POST'){delete d.sessions[sid];write(d);cookie('');return send(200,{ok:true})}
const visible=t=>account.role==='staff'||t.requesterId===account.id;
const decorate=t=>({...t,messageCount:d.messages.filter(m=>m.ticketId===t.id).length});
if(url.pathname==='/api/tickets'&&req.method==='GET')return send(200,d.tickets.filter(visible).sort((a,b)=>b.order-a.order||b.id.localeCompare(a.id)).map(decorate));
if(url.pathname==='/api/tickets'&&req.method==='POST'){if(account.role!=='requester')return send(403,{error:'Action unavailable'});const subject=String(b.subject??'').replace(/[\r\n]/g,'').replace(/^[ \t]+|[ \t]+$/g,'');const description=normalize(b.description);if(!subject||[...subject].length>80||!valid(description,2000)||!['normal','urgent'].includes(b.priority))return send(400,{error:'Check fields'});const t={id:crypto.randomUUID(),requesterId:account.id,subject,description,priority:b.priority,status:'open',assigneeId:null,order:Math.max(0,...d.tickets.map(t=>t.order))+1};d.tickets.push(t);write(d);return send(200,t)}
const match=/^\/api\/tickets\/([^/]+)(?:\/(claim|resolve|reopen|messages))?$/.exec(url.pathname);
if(match){const t=d.tickets.find(t=>t.id===match[1]);if(!t||!visible(t))return send(404,{error:'Ticket unavailable'});if(req.method==='GET'&&!match[2])return send(200,{...decorate(t),messages:d.messages.filter(m=>m.ticketId===t.id).sort((a,b)=>a.order-b.order||a.id.localeCompare(b.id))});if(req.method==='POST'){const action=match[2],staff=account.role==='staff';if(action==='claim'&&staff&&t.status==='open'&&!t.assigneeId){t.status='in-progress';t.assigneeId=account.id}else if(action==='resolve'&&staff&&t.status==='in-progress'&&t.assigneeId===account.id){t.status='resolved'}else if(action==='reopen'&&!staff&&t.status==='resolved'){t.status='open';t.assigneeId=null}else if(action==='messages'&&['open','in-progress'].includes(t.status)){const body=normalize(b.body);if(!valid(body,1000))return send(400,{error:'Check fields'});d.messages.push({id:crypto.randomUUID(),ticketId:t.id,authorId:account.id,body,order:Math.max(0,...d.messages.map(m=>m.order))+1})}else return send(403,{error:'Action unavailable'});write(d);return send(200,{ok:true})}}
send(404,{error:'Page not found'});
}catch(e){console.error(e.message);send(500,{error:'Server error'})}
});server.listen(port,'0.0.0.0',()=>console.log(`Support desk running on http://localhost:${port}`));
