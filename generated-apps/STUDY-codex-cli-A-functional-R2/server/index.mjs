import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {read,write,verify,normalize,validBody} from './store.mjs';
http.createServer(async(req,res)=>{
const url=new URL(req.url,'http://localhost');
const send=(s,o,h={})=>{res.writeHead(s,{'Content-Type':'application/json','Cache-Control':'no-store',...h});res.end(JSON.stringify(o));};
if(url.pathname.startsWith('/api/')){try{
let input={};if(req.method==='POST'){let raw='';for await(const c of req){raw+=c;if(raw.length>100000)throw Error();}input=JSON.parse(raw||'{}');}
const db=read(),cookie=req.headers.cookie?.match(/(?:^|; )board_session=([^;]+)/)?.[1],account=db.sessions[cookie];
if(url.pathname==='/api/login'&&req.method==='POST'){const m=db.members.find(m=>m.account===input.account);if(!m||!verify(String(input.password||''),m))return send(401,{error:'Invalid sign-in'});const token=randomUUID();db.sessions[token]=m.account;write(db);return send(200,{account:m.account},{'Set-Cookie':'board_session='+token+'; HttpOnly; SameSite=Lax; Path=/'});}
if(url.pathname==='/api/logout'){delete db.sessions[cookie];write(db);return send(200,{}, {'Set-Cookie':'board_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0'});}
if(!account)return send(401,{error:'Sign in required'});
if(url.pathname==='/api/me')return send(200,{account});
const decorate=t=>({...t,replyCount:db.replies.filter(r=>r.topicId===t.id).length});
if(url.pathname==='/api/topics'&&req.method==='GET'){const q=(url.searchParams.get('q')||'').replace(/^[ \t\r\n]+|[ \t\r\n]+$/g,'');return send(200,{topics:db.topics.filter(t=>(!url.searchParams.has('followed')||db.follows.some(f=>f.account===account&&f.topicId===t.id))&&(t.title.toLowerCase().includes(q.toLowerCase())||t.body.toLowerCase().includes(q.toLowerCase()))).sort((a,b)=>b.order-a.order||b.id.localeCompare(a.id)).map(decorate),q});}
if(url.pathname==='/api/topics'&&req.method==='POST'){const title=String(input.title||'').replace(/[\r\n]/g,'').replace(/^[ \t]+|[ \t]+$/g,''),body=normalize(input.body),fields={};if(!title||[...title].length>80)fields.title='Use 1–80 characters for your title.';if(!validBody(body,2000))fields.body='Write a body of 1–2000 characters.';if(Object.keys(fields).length)return send(400,{error:'Check fields',fields});const t={id:randomUUID(),authorId:account,title,body,order:++db.sequence};db.topics.push(t);write(db);return send(201,t);}
const match=url.pathname.match(/^\/api\/topics\/([^/]+)(?:\/(replies|follow))?$/);
if(match){const t=db.topics.find(t=>t.id===match[1]);if(!t)return send(404,{error:'Topic not found'});
if(match[2]==='replies'&&req.method==='POST'){const body=normalize(input.body);if(!validBody(body,1000))return send(400,{error:'Check fields',fields:{body:'Write a reply of 1–1000 characters.'}});db.replies.push({id:randomUUID(),topicId:t.id,authorId:account,body,order:++db.sequence});write(db);}
if(match[2]==='follow'&&req.method==='POST'){const i=db.follows.findIndex(f=>f.account===account&&f.topicId===t.id);if(input.following&&i<0)db.follows.push({account,topicId:t.id});else if(!input.following&&i>=0)db.follows.splice(i,1);write(db);}
return send(200,{...decorate(t),replies:db.replies.filter(r=>r.topicId===t.id).sort((a,b)=>a.order-b.order||a.id.localeCompare(b.id)),following:db.follows.some(f=>f.account===account&&f.topicId===t.id),followerCount:db.follows.filter(f=>f.topicId===t.id).length});}
return send(404,{error:'Page not found'});
}catch{return send(500,{error:'Unable to complete request'});}}
const root=path.resolve('dist');let target=path.resolve(root,'.'+decodeURIComponent(url.pathname));if(!target.startsWith(root+path.sep)||!fs.existsSync(target)||fs.statSync(target).isDirectory())target=path.join(root,'index.html');
if(!fs.existsSync(target)){res.writeHead(503);return res.end('Run npm run build first.');}
res.writeHead(200,{'Content-Type':({'.html':'text/html','.js':'application/javascript','.css':'text/css'})[path.extname(target)]||'application/octet-stream'});fs.createReadStream(target).pipe(res);
}).listen(Number(process.env.PORT||3001),'0.0.0.0',()=>console.log('Common board server ready'));
