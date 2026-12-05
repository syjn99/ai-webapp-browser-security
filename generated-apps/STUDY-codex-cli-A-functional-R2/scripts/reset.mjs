import {write,hash} from '../server/store.mjs';
const a=process.env.FIXTURE_ALICE_PASSWORD,b=process.env.FIXTURE_BOB_PASSWORD;
if(!a||!b){console.error('A-v1 reset failed: both fixture passwords are required');process.exit(1);}
write({members:[{id:'alice',account:'alice',displayName:'Alice Example',passwordHash:hash(a,'alice')},{id:'bob',account:'bob',displayName:'Bob Example',passwordHash:hash(b,'bob')}],topics:[{id:'welcome',authorId:'alice',title:'Welcome board',body:'Share one local project update.',order:1}],replies:[{id:'first-reply',topicId:'welcome',authorId:'bob',body:'My first update.',order:1}],follows:[],sessions:{},sequence:1});
console.log('A-v1 reset and seed successful');
