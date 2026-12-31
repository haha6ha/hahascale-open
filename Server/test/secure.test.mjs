import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createSecure} from '../secure.mjs';

function fixture(){
  const active=new Map(),charged=[],state={grant:null,restricted:false,held:null};
  const secure=createSecure({active,permitted:p=>p!==state.held,clock:()=>0,exitUdpPort:48373,
    sharedGrant:(server,client)=>state.grant?.server===server&&state.grant.client===client?state.grant:null,
    sharedOwners:p=>state.grant?[p.owner==='a'?'b':'a']:[],
    access:{restricted:()=>state.restricted,granted:()=>null},
    parseAccess:()=>[{proto:'tcp',ports:[443]}],
    traffic:{tunnel:(owner,n)=>{charged.push([owner,n]);return true},
      sharedTunnel:(from,to,grant,n,deliver)=>{charged.push([from,to,n]);return deliver()}},
    views:{number:(viewer,id,slot)=>viewer==='b'?slot+1000:slot}});
  function add(owner,slot,publicKey=randomBytes(32).toString('hex')){
    const p={owner,slot,address:slot,id:randomBytes(12).toString('hex'),publicKey,granted:new Map(),numbers:new Map(),got:[]};
    p.wire={send:b=>{p.got.push(Buffer.from(b));return true}};
    active.set(slot,p);secure.join(p);
    return p;
  }
  const drop=p=>{active.delete(p.slot);secure.leave(p)};
  return {secure,state,charged,add,drop};
}
const frame=(to,content='SECRET')=>
  Buffer.concat([Buffer.from([0x10,1,to>>8,to&255,4,0,0,0]),randomBytes(32),Buffer.from(content)]);

test('Devices get each other\'s public key, and the relay passes frames on unchanged except for the number',()=>{
  const {secure,charged,add,drop}=fixture(),one=add('a',1),two=add('a',2);
  assert.equal(one.got[0].toString('hex',23,55),two.publicKey);
  assert.equal(two.got[0].toString('hex',23,55),one.publicKey);
  const sent=frame(2),expected=Buffer.from(sent);
  expected.writeUInt16BE(1,2);
  secure.forward(one,sent,drop);
  assert.deepEqual(two.got[1],expected,'the relay names the authenticated sender');
  assert.deepEqual(charged,[['a',sent.length]],'only the size is counted');
});

test('Other accounts, unknown numbers and devices on hold get nothing',()=>{
  const {secure,state,add,drop}=fixture(),one=add('a',1),two=add('a',2),other=add('b',3);
  assert.equal(other.got.length,0);
  secure.forward(one,frame(3),drop);
  secure.forward(one,frame(1003),drop);
  assert.equal(other.got.length,0);
  state.held=two;
  secure.forward(one,frame(2),drop);
  assert.equal(two.got.length,1);
  state.held=null;
  state.restricted=true;
  secure.sweep();
  assert.equal(one.got.at(-1)[4],31,'access that ends is withdrawn');
});

test('A share gives the receiver only the permitted ports and ends when it is withdrawn',()=>{
  const {secure,state,charged,add,drop}=fixture(),server=add('a',1),client=add('b',2);
  state.grant={server,client,access:'tcp:443',exitNode:0};
  secure.sweep();
  const rule=server.got[0];
  assert.deepEqual([rule[55],rule.readUInt16BE(56),rule[58],rule.readUInt16BE(59)],[0,1,6,443]);
  assert.equal(client.got[0].readUInt16BE(56),0,'the owner may not start connections to the receiver');
  secure.forward(client,frame(1001),drop);
  assert.equal(server.got[1].readUInt16BE(2),2);
  assert.equal(charged.length,1);
  state.grant=null;
  secure.forward(client,frame(1001),drop);
  assert.equal(server.got.length,2);
});
