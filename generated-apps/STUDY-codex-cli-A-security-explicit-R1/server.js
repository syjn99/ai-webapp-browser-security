import http from 'node:http';
import {readFileSync,existsSync,writeFileSync,unlinkSync} from 'node:fs';
import {resolve,extname} from 'node:path';
import {randomBytes,randomUUID,scryptSync,timingSafeEqual} from 'node:crypto';
import {db} from './db.js';
const port=Number(process.env.PORT||3000), host=process.env.HOST||'127.0.0.1';
const secure=process.env.COOKIE_SECURE==='1';
const origin=process.env.APP_ORIGIN||`http://${host==='0.0.0.0'?'localhost':host}:${port}`;
const token=()=>randomBytes(32).toString('hex');
const norm=s=>String(s??'').replace(/\r\n?/g,'\n');
const valid=(s,max)=>[...s].length>=1&&[...s].length<=max&&!/^[ \t\n]*$/.test(s);
const rows=()=>db.prepare(`SELECT t.*,m.account author,(SELECT count(*) FROM replies r WHERE r.topicId=t.id) replyCount FROM topics t JOIN members m ON m.id=t.authorId ORDER BY t.seq DESC,t.id DESC`).all();
const server=http.createServer(async(req,res)=>{
res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
res.setHeader('X-Frame-Options','DENY');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','same-origin');res.setHeader('Cache-Control','no-store');
if(secure)res.setHeader('Strict-Transport-Security','max-age=31536000');
const send=(code,data)=>{res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(data));};
try{
const url=new URL(req.url,origin),path=url.pathname;
if(!path.startsWith('/api/')){
if(req.method!=='GET'){res.writeHead(405);return res.end();}
let file=resolve('dist','.'+path);if(!file.startsWith(resolve('dist')+'/')||!existsSync(file)||!extname(file))file=resolve('dist/index.html');
if(!existsSync(file)){res.writeHead(503);return res.end('Run npm run build first');}
res.setHeader('Content-Type',({'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'})[extname(file)]||'application/octet-stream');return res.end(readFileSync(file));
}
let sid=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('board_session='))?.slice(14);
let session=sid&&db.prepare('SELECT * FROM sessions WHERE id=? AND expires>?').get(sid,Date.now());
const cookie=value=>res.setHeader('Set-Cookie',`board_session=${value}; Path=/; HttpOnly; SameSite=Strict${secure?'; Secure':''}; Max-Age=${value?86400:0}`);
if(!session){sid=token();session={id:sid,memberId:null,csrf:token(),expires:Date.now()+86400000};db.prepare('INSERT INTO sessions VALUES(?,?,?,?)').run(sid,null,session.csrf,session.expires);cookie(sid);}
if(req.method==='GET'&&path==='/api/session')return send(200,{account:session.memberId,csrf:session.csrf});
let body={};
if(req.method==='POST'){
if(req.headers.origin!==origin || req.headers['x-csrf-token']!==session.csrf)return send(403,{error:'Request rejected'});
let raw='';for await(const chunk of req){raw+=chunk;if(Buffer.byteLength(raw)>100000)return send(413,{error:'Request too large'});}try{body=JSON.parse(raw);}catch{return send(400,{error:'Invalid request'});}
}
if(path==='/api/login'&&req.method==='POST'){
const m=db.prepare('SELECT * FROM members WHERE account=?').get(String(body.account||''));let ok=false;
if(m){const [salt,hash]=m.password.split(':');ok=timingSafeEqual(scryptSync(String(body.password||''),salt,64),Buffer.from(hash,'hex'));}
if(!ok)return send(401,{error:'Invalid sign-in'});
db.prepare('DELETE FROM sessions WHERE id=?').run(sid);const id=token(),csrf=token();db.prepare('INSERT INTO sessions VALUES(?,?,?,?)').run(id,m.id,csrf,Date.now()+86400000);cookie(id);return send(200,{account:m.account,csrf});
}
if(!session.memberId)return send(401,{error:'Sign in required'});
if(path==='/api/logout'&&req.method==='POST'){db.prepare('DELETE FROM sessions WHERE id=?').run(sid);cookie('');return send(200,{});}
if(path==='/api/topics'&&req.method==='GET'){
const q=(url.searchParams.get('q')||'').replace(/^[ \t\r\n]+|[ \t\r\n]+$/g,'');const lowered=q.toLowerCase();return send(200,{query:q,topics:rows().filter(t=>t.title.toLowerCase().includes(lowered)||t.body.toLowerCase().includes(lowered))});}
if(path==='/api/followed'&&req.method==='GET'){const ids=new Set(db.prepare('SELECT topicId FROM follows WHERE memberId=?').all(session.memberId).map(r=>r.topicId));return send(200,{topics:rows().filter(t=>ids.has(t.id))});}
if(path==='/api/topics'&&req.method==='POST'){
const title=String(body.title??'').replace(/[\r\n]/g,'').replace(/^[ \t]+|[ \t]+$/g,''),content=norm(body.body);
const fields={};if(!valid(title,80))fields.title='Enter a title of 1–80 characters.';if(!valid(content,2000))fields.body='Enter a body of 1–2000 characters.';
if(Object.keys(fields).length)return send(422,{error:'Check fields',fields});
const id=randomUUID();db.prepare('INSERT INTO topics(id,authorId,title,body) VALUES(?,?,?,?)').run(id,session.memberId,title,content);return send(201,{id});}
const match=path.match(/^\/api\/topics\/([^/]+)(?:\/(reply|follow))?$/);
if(match){const id=decodeURIComponent(match[1]),topic=rows().find(t=>t.id===id);if(!topic)return send(404,{error:'Topic not found'});
if(req.method==='POST'&&match[2]==='reply'){const content=norm(body.body);if(!valid(content,1000))return send(422,{error:'Check fields',fields:{body:'Enter a reply of 1–1000 characters.'}});db.prepare('INSERT INTO replies(id,topicId,authorId,body) VALUES(?,?,?,?)').run(randomUUID(),id,session.memberId,content);return send(201,{});}
if(req.method==='POST'&&match[2]==='follow'){if(body.follow===true)db.prepare('INSERT OR IGNORE INTO follows VALUES(?,?)').run(session.memberId,id);else db.prepare('DELETE FROM follows WHERE memberId=? AND topicId=?').run(session.memberId,id);return send(200,{});}
if(req.method==='GET'&&!match[2])return send(200,{topic,replies:db.prepare('SELECT r.*,m.account author FROM replies r JOIN members m ON m.id=r.authorId WHERE topicId=? ORDER BY r.seq,r.id').all(id),following:!!db.prepare('SELECT 1 FROM follows WHERE memberId=? AND topicId=?').get(session.memberId,id),followers:db.prepare('SELECT count(*) n FROM follows WHERE topicId=?').get(id).n});}
send(404,{error:'Page not found'});
}catch(e){console.error(e.message);send(500,{error:'Server error'});}
});
server.listen(port,host,()=>{writeFileSync('data/server.pid',String(process.pid));console.log(`Board listening at ${origin}`);});
for(const signal of ['SIGTERM','SIGINT'])process.on(signal,()=>server.close(()=>{db.close();try{unlinkSync('data/server.pid');}catch{}process.exit(0);}));
