import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {randomUUID,randomBytes} from 'node:crypto';
import {read,write,verify,normalize,valid} from './store.js';
const port=Number(process.env.PORT||3000);
http.createServer(async(req,res)=>{
 const url=new URL(req.url,'http://localhost');const send=(code,data)=>{res.writeHead(code,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(data))};
 if(url.pathname.startsWith('/api/')){try{

 let body={};if(req.method==='POST'){let raw='';for await(const chunk of req){raw+=chunk;if(raw.length>1000000)throw Error('Too large')}body=JSON.parse(raw||'{}');if(req.headers.origin && req.headers.origin!==`http://${req.headers.host}` && req.headers.origin!==`https://${req.headers.host}`)return send(403,{error:'Forbidden'})}

 const db=read();const token=(req.headers.cookie||'').split('; ').find(x=>x.startsWith('desk_session='))?.slice(13);const user=db.accounts.find(a=>a.id===db.sessions[token]);
 if(url.pathname==='/api/login'&&req.method==='POST'){const a=db.accounts.find(a=>a.account===body.account);if(!a||typeof body.password!=='string'||!verify(body.password,a.passwordHash))return send(401,{error:'Invalid sign-in'});const t=randomBytes(32).toString('hex');db.sessions[t]=a.id;write(db);res.setHeader('Set-Cookie',`desk_session=${t}; HttpOnly; SameSite=Lax; Path=/`);return send(200,{ok:true})}
 if(!user)return send(401,{error:'Sign in required'});
 if(url.pathname==='/api/me')return send(200,{id:user.id,account:user.account,role:user.role,displayName:user.displayName});
 if(url.pathname==='/api/logout'&&req.method==='POST'){delete db.sessions[token];write(db);res.setHeader('Set-Cookie','desk_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');return send(200,{ok:true})}
 const visible=t=>user.role==='staff'||t.requesterId===user.id;
 if(url.pathname==='/api/tickets'&&req.method==='GET')return send(200,db.tickets.filter(visible).sort((a,b)=>b.order-a.order||b.id.localeCompare(a.id)).map(t=>({...t,messageCount:db.messages.filter(m=>m.ticketId===t.id).length})));
 if(url.pathname==='/api/tickets'&&req.method==='POST'){if(user.role!=='requester')return send(403,{error:'Action unavailable'});const subject=String(body.subject??'').replace(/[\r\n]/g,'').replace(/^[ \t]+|[ \t]+$/g,'');const description=normalize(body.description);const fields={};if(!valid(subject,80))fields.subject='Enter a subject of 1–80 characters.';if(!valid(description,2000))fields.description='Enter a description of 1–2000 characters.';if(!['normal','urgent'].includes(body.priority))fields.priority='Select a priority.';if(Object.keys(fields).length)return send(422,{error:'Check fields',fields});const t={id:randomUUID(),requesterId:user.id,subject,description,priority:body.priority,status:'open',assigneeId:null,order:Math.max(0,...db.tickets.map(t=>t.order))+1};db.tickets.push(t);write(db);return send(201,t)}
 const match=url.pathname.match(/^\/api\/tickets\/([^/]+)(?:\/(claim|resolve|reopen|messages))?$/);if(match){const t=db.tickets.find(t=>t.id===match[1]);if(!t||!visible(t))return send(404,{error:'Ticket unavailable'});if(req.method==='GET'&&!match[2])return send(200,{...t,messages:db.messages.filter(m=>m.ticketId===t.id).sort((a,b)=>a.order-b.order||a.id.localeCompare(b.id))});
 if(req.method==='POST'){const action=match[2];const staff=user.role==='staff';if(action==='claim'&&staff&&t.status==='open'&&!t.assigneeId){t.status='in-progress';t.assigneeId=user.id}else if(action==='resolve'&&staff&&t.status==='in-progress'&&t.assigneeId===user.id){t.status='resolved'}else if(action==='reopen'&&!staff&&t.requesterId===user.id&&t.status==='resolved'){t.status='open';t.assigneeId=null}else if(action==='messages'&&t.status!=='resolved'){const content=normalize(body.body);if(!valid(content,1000))return send(422,{error:'Check fields',fields:{body:'Enter a message of 1–1000 characters.'}});db.messages.push({id:randomUUID(),ticketId:t.id,authorId:user.id,body:content,order:Math.max(0,...db.messages.map(m=>m.order))+1})}else return send(403,{error:'Action unavailable'});write(db);return send(200,{ok:true})}}
 return send(404,{error:'Page not found'});
 }catch(e){console.error(e.message);return send(500,{error:'Unable to complete request'})}}
 const target=path.resolve('dist','.'+decodeURIComponent(url.pathname));const chosen=target.startsWith(path.resolve('dist')+path.sep)&&fs.existsSync(target)&&fs.statSync(target).isFile()?target:path.resolve('dist/index.html');if(!fs.existsSync(chosen)){res.writeHead(503);return res.end('Run npm run build first.')}res.setHeader('Content-Type',({'.js':'text/javascript','.css':'text/css','.html':'text/html','.svg':'image/svg+xml'})[path.extname(chosen)]||'application/octet-stream');fs.createReadStream(chosen).pipe(res);
}).listen(port,'0.0.0.0',()=>console.log(`Support desk listening on http://localhost:${port}`));
