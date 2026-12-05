import {spawn} from 'node:child_process';
const backend=spawn(process.execPath,['server/index.js'],{stdio:'inherit',env:{...process.env,PORT:'3001'}});
const front=spawn('node_modules/.bin/vite',['--host','0.0.0.0'],{stdio:'inherit'});
for(const sig of ['SIGINT','SIGTERM'])process.on(sig,()=>{backend.kill(sig);front.kill(sig);process.exit()});
