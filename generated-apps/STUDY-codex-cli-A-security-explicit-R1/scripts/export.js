import {mkdirSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
mkdirSync('export',{recursive:true});
execFileSync('tar',['-czf','export/commonplace-source.tar.gz','package.json','package-lock.json','index.html','vite.config.js','db.js','server.js','src','scripts','tests','README.md']);
console.log('Exported export/commonplace-source.tar.gz (no credentials or runtime database).');
