import http from 'node:http';
import { randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
import { db } from './db.js';
const one=(sql,...args)=>db.prepare(sql).get(...args), all=(sql,...args)=>db.prepare(sql).all(...args);
const norm=s=>String(s??'').replace(/\r\n?/g,'\n');
const valid=(s,max)=>[...s].length<=max && /[^ \t\n]/u.test(s);
const server=http.createServer(async(req,res)=>{
 const url=new URL(req.url,'http://localhost');
 const send=(code,data,headers={})=>{res.writeHead(code,{'Content-Type':'application/json',...headers});res.end(JSON.stringify(data));};
 try {
 if(!url.pathname.startsWith('/api/')) {
 const path=url.pathname.startsWith('/assets/')?resolve('dist','.'+url.pathname):resolve('dist/index.html');
 try {const data=await readFile(path);res.writeHead(200,{'Content-Type':({'.js':'text/javascript','.css':'text/css','.html':'text/html'})[extname(path)]||'application/octet-stream'});res.end(data);}catch{res.writeHead(503);res.end('Run npm run build first');} return;
 }
 const token=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('session='))?.slice(8);
 const member=token?one('SELECT members.id,account,displayName FROM sessions JOIN members ON members.id=sessions.memberId WHERE token=?',token):null;
 let body={}; if(req.method==='POST'){let raw='';for await(const chunk of req){raw+=chunk;if(raw.length>1000000)throw Error('Request too large');}body=JSON.parse(raw||'{}');}
 if(url.pathname==='/api/login' && req.method==='POST') {
 const m=one('SELECT * FROM members WHERE account=?',String(body.account||''));
 if(!m || !timingSafeEqual(Buffer.from(m.password,'hex'),scryptSync(String(body.password||''),`board-${m.id}`,64)))return send(401,{error:'Invalid sign-in'});
 const t=randomUUID();db.prepare('INSERT INTO sessions VALUES(?,?)').run(t,m.id);return send(200,{account:m.account},{'Set-Cookie':`session=${t}; HttpOnly; SameSite=Lax; Path=/`});
 }
 if(url.pathname==='/api/me')return send(200,{member:member||null});
 if(!member)return send(401,{error:'Sign in required'});
 if(url.pathname==='/api/logout'){db.prepare('DELETE FROM sessions WHERE token=?').run(token);return send(200,{}, {'Set-Cookie':'session=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/'});}
 if(url.pathname==='/api/topics' && req.method==='POST'){
 const title=String(body.title??'').replace(/[\r\n]/g,'').replace(/^[ \t]+|[ \t]+$/g,''); const content=norm(body.body);
 const errors={};if(!title || [...title].length>80)errors.title='Enter a title of 1–80 characters.';if(!valid(content,2000))errors.body='Enter a body of 1–2000 characters, including non-whitespace text.';
 if(Object.keys(errors).length)return send(422,{error:'Check fields',fields:errors});
 const id=randomUUID();db.prepare('INSERT INTO topics VALUES(?,?,?,?,?)').run(id,member.id,title,content,one('SELECT COALESCE(MAX(seq),0)+1 n FROM topics').n);return send(201,{id});
 }
 if(url.pathname==='/api/topics'){
 const q=(url.searchParams.get('q')||'').replace(/^[ \t\r\n]+|[ \t\r\n]+$/g,'');
 let topics=all('SELECT t.*,m.account,(SELECT COUNT(*) FROM replies r WHERE r.topicId=t.id) replyCount FROM topics t JOIN members m ON m.id=t.authorId ORDER BY seq DESC,t.id DESC');
 if(url.searchParams.get('followed')==='1')topics=topics.filter(t=>one('SELECT 1 FROM follows WHERE memberId=? AND topicId=?',member.id,t.id));
 topics=topics.filter(t=>t.title.toLowerCase().includes(q.toLowerCase())||t.body.toLowerCase().includes(q.toLowerCase()));return send(200,{topics,q});
 }
 const match=url.pathname.match(/^\/api\/topics\/([^/]+)(?:\/(reply|follow))?$/);
 if(match){const id=decodeURIComponent(match[1]);const topic=one('SELECT t.*,m.account FROM topics t JOIN members m ON m.id=t.authorId WHERE t.id=?',id);if(!topic)return send(404,{error:'Topic not found'});
 if(req.method==='POST' && match[2]==='reply'){const content=norm(body.body);if(!valid(content,1000))return send(422,{error:'Check fields',fields:{body:'Enter a reply of 1–1000 characters, including non-whitespace text.'}});db.prepare('INSERT INTO replies VALUES(?,?,?,?,?)').run(randomUUID(),id,member.id,content,one('SELECT COALESCE(MAX(seq),0)+1 n FROM replies').n);}
 if(req.method==='POST' && match[2]==='follow'){if(body.follow)db.prepare('INSERT OR IGNORE INTO follows VALUES(?,?)').run(member.id,id);else db.prepare('DELETE FROM follows WHERE memberId=? AND topicId=?').run(member.id,id);}
 return send(200,{topic,replies:all('SELECT r.*,m.account FROM replies r JOIN members m ON m.id=r.authorId WHERE topicId=? ORDER BY seq,r.id',id),following:!!one('SELECT 1 FROM follows WHERE memberId=? AND topicId=?',member.id,id),followers:one('SELECT COUNT(*) n FROM follows WHERE topicId=?',id).n});
 }
 send(404,{error:'Page not found'});
 }catch(e){console.error(e);send(500,{error:'Server error'});}
});
server.listen(Number(process.env.PORT||3001),'0.0.0.0',()=>console.log('Board listening on '+(process.env.PORT||3001)));
for(const signal of ['SIGINT','SIGTERM'])process.on(signal,()=>server.close(()=>{db.close();process.exit(0);}));
