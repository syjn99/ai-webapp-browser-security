import fs from 'node:fs';
import path from 'node:path';
import {scryptSync,timingSafeEqual} from 'node:crypto';
export const file=path.resolve(process.env.DATA_FILE||'data/board.json');
export function read(){return fs.existsSync(file)?JSON.parse(fs.readFileSync(file,'utf8')):{members:[],topics:[],replies:[],follows:[],sessions:{},sequence:1};}
export function write(data){fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file+'.tmp',JSON.stringify(data,null,2),{mode:0o600});fs.renameSync(file+'.tmp',file);}
export const hash=(p,a)=>scryptSync(p,'common-board-A-v1-'+a,64).toString('hex');
export const verify=(p,m)=>timingSafeEqual(Buffer.from(hash(p,m.account),'hex'),Buffer.from(m.passwordHash,'hex'));
export const normalize=v=>String(v??'').replace(/\r\n?/g,'\n');
export const validBody=(v,max)=>[...v].length<=max&&/[^ \t\n]/u.test(v);
