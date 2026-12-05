import {spawnSync} from 'node:child_process';
import {rmSync} from 'node:fs';
const output='common-source.zip';
rmSync(output,{force:true});
const result=spawnSync('zip',['-r',output,'src','server','scripts','package.json','package-lock.json','index.html','vite.config.js','README.md'],{stdio:'inherit'});
process.exit(result.status??1);
