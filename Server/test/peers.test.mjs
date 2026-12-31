import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {peerRooms} from '../peers.mjs';

function fixture(t){
  const state={now:0,live:new Set(['one','two','three'])},counted=[];
  const rooms=peerRooms({clock:()=>state.now,alive:session=>state.live.has(session),
    requireThat(ok,status,message){if(!ok)throw Object.assign(new Error(message),{status})},
    text:(s,n)=>typeof s==='string'&&s.length<=n&&!/[\p{Cc}\p{Cf}]/u.test(s),
    traffic:{allowed:()=>({directKiB:0}),report(){},charge(owner,field,n){counted.push([field,n])}}});
  t.after(()=>rooms.close());
  return {state,counted,call:(session,body,owner='a')=>rooms.exchange(owner,session,body)};
}
const refused=(work,status)=>assert.throws(work,e=>e.status===status);
const code='0123456789ab';

test('A protected pairing carries only what the devices encrypted',t=>{
  const {call,counted}=fixture(t);
  refused(()=>call('one',{action:'create',mode:'relay',sealed:true,code:'PLAINCODE'}),400);
  const host=call('one',{action:'create',mode:'relay',sealed:true,code});
  const guest=call('two',{action:'join',mode:'relay',sealed:true,code});
  refused(()=>call('one',{...host,action:'send',message:'hello'}),400);
  const message=randomBytes(60).toString('base64');
  call('one',{...host,action:'send',message});
  assert.equal(call('two',{...guest,action:'poll',ack:0}).messages[0].message,message);
  const data=randomBytes(500).toString('base64'),name=randomBytes(48).toString('base64');
  call('one',{...host,action:'upload',name,data});
  const {file}=call('two',{...guest,action:'poll',ack:1});
  assert.equal(file.name,name);
  assert.equal(call('two',{...guest,action:'download',id:file.id}).data,data);
  call('two',{...guest,action:'discard',id:file.id});
  refused(()=>call('two',{...guest,action:'download',id:file.id}),404);
  assert.ok(counted.every(([,n])=>Number.isInteger(n)));
});

test('Pairings are limited to one account and two devices, and end by themselves',t=>{
  const {call,state}=fixture(t),create=()=>call('one',{action:'create',mode:'relay',sealed:true,code});
  const join=(session,owner)=>call(session,{action:'join',mode:'relay',sealed:true,code},owner);
  create();
  refused(()=>join('two','b'),404);
  state.now=120000;
  refused(()=>join('two'),404);
  const host=(state.now=0,call('one',{action:'create',mode:'relay',sealed:true,code:'ba9876543210'}));
  const guest=call('two',{action:'join',mode:'relay',sealed:true,code:host.code});
  refused(()=>call('three',{action:'join',mode:'relay',sealed:true,code:host.code}),400);
  refused(()=>call('three',{...guest,action:'poll',ack:0}),403);
  state.live.delete('one');
  refused(()=>call('two',{...guest,action:'poll',ack:0}),404,'signing out ends the pairing');
});
