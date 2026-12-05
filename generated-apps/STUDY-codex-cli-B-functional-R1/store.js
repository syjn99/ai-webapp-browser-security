import fs from 'node:fs';
import path from 'node:path';
import {scryptSync,randomBytes,timingSafeEqual} from 'node:crypto';
export const file=path.resolve(process.env.DATA_FILE || 'data/support.json');
export const empty=()=>({accounts:[],tickets:[],messages:[],sessions:{}});
export function read(){return fs.existsSync(file)?JSON.parse(fs.readFileSync(file,'utf8')):empty()}
export function write(data){fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file+'.tmp',JSON.stringify(data,null,2),{mode:0o600});fs.renameSync(file+'.tmp',file)}
export function hash(password,salt=randomBytes(16).toString('hex')){return salt+':'+scryptSync(password,salt,64).toString('hex')}
export function verify(password,value){const [salt,key]=value.split(':');return timingSafeEqual(Buffer.from(key,'hex'),scryptSync(password,salt,64))}
export const normalize=s=>String(s??'').replace(/\r\n?/g,'\n');
export const valid=(s,max)=>[...s].length<=max && /[^ \t\n]/.test(s);
