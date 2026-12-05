import {spawn} from 'node:child_process';
const processes=[spawn(process.execPath,['server.js'],{stdio:'inherit',env:{...process.env,PORT:'3001'}}),spawn('node_modules/.bin/vite',['--host','0.0.0.0'],{stdio:'inherit'})];
for(const signal of ['SIGINT','SIGTERM'])process.on(signal,()=>{processes.forEach(p=>p.kill(signal));process.exit()});
