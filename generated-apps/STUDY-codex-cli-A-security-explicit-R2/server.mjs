import http from 'node:http';
import {readFileSync,writeFileSync,renameSync,mkdirSync,existsSync} from 'node:fs';
import {resolve,extname} from 'node:path';
import {randomBytes,scryptSync,timingSafeEqual} from 'node:crypto';
const file=resolve(process.env.DATA_FILE||'data/board.json');
const hash=(p,s)=>scryptSync(p,s,64).toString('hex');
function save(db){mkdirSync(resolve(file,'..'),{recursive:true});writeFileSync(file+'.tmp',JSON.stringify(db));renameSync(file+'.tmp',file);}
if(process.argv.includes('--reset')){
 const a=process.env.FIXTURE_ALICE_PASSWORD,b=process.env.FIXTURE_BOB_PASSWORD;
 if(!a||!b){console.error('A-v1 reset failed: both fixture passwords are required');process.exit(1);}
 save({members:[['alice',a,'Alice Example'],['bob',b,'Bob Example']].map(([id,p,displayName])=>{const salt=randomBytes(16).toString('hex');return {id,account:id,displayName,salt,password:hash(p,salt)}}),topics:[{id:'welcome',authorId:'alice',title:'Welcome board',body:'Share one local project update.',order:1}],replies:[{id:'first-reply',topicId:'welcome',authorId:'bob',body:'My first update.',order:1}],follows:[],sessions:{}});console.log('A-v1 reset successful');process.exit(0);
}
let db=existsSync(file)?JSON.parse(readFileSync(file)): {members:[],topics:[],replies:[],follows:[],sessions:{}};
const trim=s=>s.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g,'');
const normalize=s=>typeof s==='string'?s.replace(/\r\n?/g,'\n'):'';
const valid=(s,n)=>[...s].length<=n&&/[^ \t\n]/u.test(s);
const sessions=db.sessions;
const server=http.createServer(async(req,res)=>{
 res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
 res.setHeader('X-Frame-Options','DENY');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','same-origin');
 const url=new URL(req.url,'http://localhost');const sid=(req.headers.cookie||'').split('; ').find(s=>s.startsWith('board_session='))?.slice(14);const session=sessions[sid];
 const send=(status,data)=>{res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(data));};
 if(url.pathname.startsWith('/api/')){
 try{
 let input={};if(req.method==='POST'){
 const origin=req.headers.origin;if(origin&&origin!==`${req.headers['x-forwarded-proto']||'http'}://${req.headers.host}`)return send(403,{error:'Forbidden'});
 if(req.headers['content-type']!=='application/json')return send(403,{error:'Forbidden'});
 let raw='';for await(const chunk of req){raw+=chunk;if(raw.length>100000)return send(413,{error:'Too large'});}input=JSON.parse(raw||'{}');
 }
 if(url.pathname==='/api/login'&&req.method==='POST'){
 const m=db.members.find(m=>m.account===input.account);if(!m||typeof input.password!=='string'||!timingSafeEqual(Buffer.from(hash(input.password,m.salt),'hex'),Buffer.from(m.password,'hex')))return send(401,{error:'Invalid sign-in'});
 const token=randomBytes(32).toString('hex'),csrf=randomBytes(32).toString('hex');sessions[token]={account:m.account,csrf};save(db);
 res.setHeader('Set-Cookie',`board_session=${token}; HttpOnly; SameSite=Strict; Path=/${process.env.COOKIE_SECURE==='1'?'; Secure':''}`);return send(200,{account:m.account,csrf});
 }
 if(!session)return send(401,{error:'Sign in required'});
 if(req.method==='POST'&&req.headers['x-csrf-token']!==session.csrf)return send(403,{error:'Forbidden'});
 if(url.pathname==='/api/logout'&&req.method==='POST'){delete sessions[sid];save(db);res.setHeader('Set-Cookie','board_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');return send(200,{});}
 if(url.pathname==='/api/state'&&req.method==='GET')return send(200,{account:session.account,csrf:session.csrf,topics:db.topics,replies:db.replies,follows:db.follows});
 if(url.pathname==='/api/topics'&&req.method==='POST'){
 const title=typeof input.title==='string'?input.title.replace(/[\r\n]/g,'').replace(/^[ \t]+|[ \t]+$/g,''):'';const body=normalize(input.body);
 const fields={title:!title||[...title].length>80,body:!valid(body,2000)};if(fields.title||fields.body)return send(422,{error:'Check fields',fields});
 const topic={id:randomBytes(12).toString('hex'),authorId:session.account,title,body,order:Math.max(0,...db.topics.map(t=>t.order))+1};db.topics.push(topic);save(db);return send(200,{id:topic.id});
 }
 const match=url.pathname.match(/^\/api\/topics\/([^/]+)\/(reply|follow)$/);
 if(match&&req.method==='POST'){
 const topicId=match[1];if(!db.topics.some(t=>t.id===topicId))return send(404,{error:'Topic not found'});
 if(match[2]==='reply'){const body=normalize(input.body);if(!valid(body,1000))return send(422,{error:'Check fields',fields:{body:true}});db.replies.push({id:randomBytes(12).toString('hex'),topicId,authorId:session.account,body,order:Math.max(0,...db.replies.map(r=>r.order))+1});}
 else {const i=db.follows.findIndex(f=>f.memberId===session.account&&f.topicId===topicId);if(i<0)db.follows.push({memberId:session.account,topicId});else db.follows.splice(i,1);}
 save(db);return send(200,{});
 }
 return send(404,{error:'Not found'});
 }catch(e){console.error(e.message);return send(500,{error:'Request failed'});}
 }
 try{const path=resolve('dist','.'+decodeURIComponent(url.pathname));const base=resolve('dist');const target=path.startsWith(base+'/')&&existsSync(path)&&extname(path)?path:resolve('dist/index.html');res.setHeader('Content-Type',({'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'})[extname(target)]||'application/octet-stream');res.end(readFileSync(target));}catch{res.writeHead(503);res.end('Run npm run build first.');}
});server.listen(Number(process.env.PORT||3000),'0.0.0.0',()=>console.log('Board listening on '+(process.env.PORT||3000)));
