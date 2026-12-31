// How the server checks passwords. Taken from the control server, which has these functions
// in a larger file. That file reads and writes the database and is not included here.
import {createHash,createHmac,scrypt,timingSafeEqual} from 'node:crypto';
import {promisify} from 'node:util';

const derive=promisify(scrypt);
const hash=s=>createHash('sha256').update(s).digest('hex');
function requireThat(ok,status,message){if(!ok)throw Object.assign(new Error(message),{status})}

// Clients from 2.2.0 compute this themselves and send only the result, as 'proof'.
// Older clients leave this slow step to the server, so only a few run at once.
let deriving=0;
export async function passwordProof(pass,salt){
  requireThat(deriving<3,429,'登录繁忙，请稍后再试。');
  deriving++;
  try{return (await derive(pass,salt,32,{N:32768,r:8,p:3,maxmem:64*1024*1024})).toString('hex');}
  finally{deriving--}
}
export const isProof=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
// The stored value must not work as a proof, so it is hashed once more.
export const seal=proof=>'2:'+hash(proof);
export const matches=(proof,verifier)=>timingSafeEqual(Buffer.from(hash(seal(proof))),Buffer.from(hash(verifier)));

// A name without an account gets a lasting salt too, so the answer does not tell which names exist.
// find() returns the salt of an account. saltKey is a random secret of the server.
export const salts=(find,saltKey)=>name=>find(name)??
  createHmac('sha256',saltKey).update(name.toLowerCase()).digest('base64url');
