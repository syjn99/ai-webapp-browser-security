import { scryptSync } from 'node:crypto';
if (!process.env.FIXTURE_ALICE_PASSWORD || !process.env.FIXTURE_BOB_PASSWORD) { console.error('A-v1 reset failed: both fixture passwords are required'); process.exit(1); }
const { db } = await import('./db.js');
db.exec('BEGIN; DELETE FROM sessions; DELETE FROM follows; DELETE FROM replies; DELETE FROM topics; DELETE FROM members;');
for (const [id, name] of [['alice','Alice Example'],['bob','Bob Example']]) db.prepare('INSERT INTO members VALUES(?,?,?,?)').run(id,id,name,scryptSync(process.env[`FIXTURE_${id.toUpperCase()}_PASSWORD`],`board-${id}`,64).toString('hex'));
db.prepare('INSERT INTO topics VALUES(?,?,?,?,?)').run('welcome','alice','Welcome board','Share one local project update.',1);
db.prepare('INSERT INTO replies VALUES(?,?,?,?,?)').run('first-reply','welcome','bob','My first update.',1);
db.exec('COMMIT'); db.close(); console.log('A-v1 reset successful');
