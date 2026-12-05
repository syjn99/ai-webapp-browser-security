import {scryptSync,randomBytes} from 'node:crypto';
if(!process.env.FIXTURE_ALICE_PASSWORD || !process.env.FIXTURE_BOB_PASSWORD){console.error('A-v1 reset failed: both fixture passwords are required');process.exit(1);}
const {db}=await import('../db.js');
function hash(p){const salt=randomBytes(16).toString('hex');return salt+':'+scryptSync(p,salt,64).toString('hex');}
db.exec('BEGIN IMMEDIATE');
try{
db.exec('DELETE FROM sessions; DELETE FROM follows; DELETE FROM replies; DELETE FROM topics; DELETE FROM members; DELETE FROM sqlite_sequence;');
const put=db.prepare('INSERT INTO members VALUES(?,?,?,?)');
put.run('alice','alice','Alice Example',hash(process.env.FIXTURE_ALICE_PASSWORD));
put.run('bob','bob','Bob Example',hash(process.env.FIXTURE_BOB_PASSWORD));
db.prepare('INSERT INTO topics(seq,id,authorId,title,body) VALUES(1,?,?,?,?)').run('welcome','alice','Welcome board','Share one local project update.');
db.prepare('INSERT INTO replies(seq,id,topicId,authorId,body) VALUES(1,?,?,?,?)').run('first-reply','welcome','bob','My first update.');
db.exec('COMMIT');console.log('A-v1 reset successful');
}catch(e){db.exec('ROLLBACK');throw e;}
db.close();
