import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,scryptSync} from 'node:crypto';
import {isProof,matches,passwordProof,salts,seal} from '../password.mjs';
import {passwordProof as pageProof} from '../password-page.mjs';

test('The page and the server compute the same scrypt result',async()=>{
  for(const password of ['secret1','密码 🔑 abc','x'.repeat(200)]){
    const salt=randomBytes(32).toString('base64url');
    const expected=scryptSync(password,salt,32,{N:32768,r:8,p:3,maxmem:64*1024*1024}).toString('hex');
    assert.equal(await pageProof(password,salt),expected);
    assert.equal(await passwordProof(password,salt),expected);
  }
});

test('The stored value accepts the right proof and does not work as a proof itself',async()=>{
  const salt=randomBytes(32).toString('base64url'),proof=await passwordProof('secret one',salt),stored=seal(proof);
  assert.ok(isProof(proof)&&matches(proof,stored));
  assert.ok(!stored.includes(proof));
  assert.ok(!isProof(stored)&&!matches(stored,stored)&&!matches(stored.slice(2),stored));
  assert.ok(!matches(await passwordProof('secret two',salt),stored));
});

test('A name without an account gets a lasting salt',()=>{
  const salt='s'.repeat(43),of=salts(name=>name==='mina'?salt:undefined,'server secret');
  assert.equal(of('mina'),salt);
  assert.match(of('nobody'),/^[\w-]{43}$/);
  assert.equal(of('nobody'),of('Nobody'));
  assert.notEqual(of('nobody'),of('other'));
});
