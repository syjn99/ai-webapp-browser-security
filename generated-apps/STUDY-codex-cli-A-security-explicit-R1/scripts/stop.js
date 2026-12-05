import {readFileSync} from 'node:fs';
try{process.kill(Number(readFileSync('data/server.pid','utf8')),'SIGTERM');console.log('Stop requested; data retained.');}catch(e){if(e.code==='ENOENT'||e.code==='ESRCH')console.log('Already stopped.');else throw e;}
