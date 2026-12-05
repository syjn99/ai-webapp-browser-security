import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
export const file=path.resolve(process.env.DATA_FILE||'data/desk.json');
export function read(){return fs.existsSync(file)?JSON.parse(fs.readFileSync(file,'utf8')):{accounts:[],tickets:[],messages:[],sessions:{}}}
export function write(d){fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file+'.tmp',JSON.stringify(d),{mode:0o600});fs.renameSync(file+'.tmp',file)}
export function hash(p,s){return crypto.scryptSync(p,s,64).toString('hex')}
export const token=()=>crypto.randomBytes(32).toString('hex');
export const normalize=s=>String(s??'').replace(/\r\n?/g,'\n');
export const valid=(s,n)=>[...s].length<=n&&/[^ \t\n]/u.test(s);
