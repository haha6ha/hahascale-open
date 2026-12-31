import test from 'node:test';
import assert from 'node:assert/strict';
import {createSocket} from 'node:dgram';
import {once} from 'node:events';
import {rendezvous} from '../direct.mjs';

const loop=Buffer.alloc(16);loop[15]=1;
function hd(kind,n=5){
  const b=Buffer.alloc(n);b.write('HDP1');b[4]=kind;return b;
}
async function fixture(t,{v6=true,own=false}={}){
  let now=1,authorized=true;
  const peer=(slot,owner)=>({slot,owner,messages:[],wire:{send(b){this.peer.messages.push(b);}}});
  const a=peer(10,1),b=peer(20,own?1:2);
  const via=rendezvous({
    clock:()=>now,eligible:()=>true,report(){},
    sharedOwners:p=>[p===a?b.owner:a.owner],
    sharedPolicy:()=>authorized?{key:'grant/1',server:a,access:'none',exit:true,until:now+60000}:null
  });
  t.after(()=>via.close());
  const port=await via.listen(0,'127.0.0.1',v6?'::1':null);
  assert.equal(via.ipv6,v6);
  for(const p of [a,b]){
    p.wire.peer=p;
    p.sock=createSocket(v6?'udp6':'udp4');
    p.sock.bind(0,v6?'::1':'127.0.0.1');await once(p.sock,'listening');
    t.after(()=>p.sock.close());
    p.send=frame=>assert.equal(via.control(p,frame),true);
    p.take=kind=>{
      const n=p.messages.findIndex(m=>m[4]===kind);
      assert.ok(n>=0,'missing HDP1 '+kind);
      return p.messages.splice(n,1)[0];
    };
    p.hello=(cap=11,ip=loop)=>{
      p.send(hd(cap));
      const hello=hd(1,27);
      hello.writeUInt16BE(p.sock.address().port,5);hello.set([192,168,1,p.slot],7);ip.copy(hello,11);
      p.send(hello);
      return p.take(2);
    };
    p.request=()=>{
      p.send(hd(14));
      const init=p.take(15);
      assert.equal(init.length,39);
      assert.equal(init.readUInt16BE(5),port);
      assert.deepEqual(init.subarray(7,23),loop);
      return Buffer.concat([hd(16),init.subarray(23)]);
    };
    p.challenge=async (registration,socket=p.sock)=>{
      const is6=registration[4]===16;
      const reply=once(socket,'message',{signal:AbortSignal.timeout(2000)});
      socket.send(registration,port,is6?'::1':'127.0.0.1');
      const [answer,source]=await reply;
      assert.equal(source.port,port);
      assert.equal(answer[4],is6?17:4);
      assert.equal(answer.length,21);
      answer[4]=is6?18:5;
      return answer;
    };
  }
  return {a,b,port,advance:ms=>{now+=ms;via.sweep();},revoke:()=>{authorized=false;via.sweep();}};
}


test('Scoped IPv6-only HDP discovery requires both UDP6 challenges and matching WSS sessions',async t=>{
  const {a,b,port,advance,revoke}=await fixture(t);
  a.hello();b.hello();
  const left=a.request(),right=b.request();
  a.send(hd(14)); // One challenge per HELLO.
  b.sock.send(left,port,'::1'); // Wrong source port cannot consume the token.
  const ack=await a.challenge(left);
  b.send(ack);
  b.send(await b.challenge(right));
  assert.deepEqual([a.messages,b.messages],[[],[]]);
  a.send(ack);
  const server=a.take(12),receiver=b.take(12);
  assert.equal(server[67],6);
  assert.equal(receiver[67],4);
  assert.equal(receiver.toString('ascii',70),'none');
  assert.deepEqual(receiver.subarray(7,17),Buffer.alloc(10));
  assert.equal(receiver.readUInt16BE(17),a.sock.address().port);
  assert.deepEqual(receiver.subarray(19,35),loop);
  assert.deepEqual(receiver.subarray(35,51),server.subarray(51,67));
  assert.equal(receiver.readUInt16BE(68),12000);
  a.send(ack);
  assert.deepEqual([a.messages,b.messages],[[],[]]);
  advance(5000);
  a.hello();b.hello();
  assert.ok(b.take(12).readUInt16BE(68)<=10000);
  a.take(12);
  revoke();
  a.take(7);b.take(7);
  assert.deepEqual([a.messages,b.messages],[[],[]]);
});

test('Consent, expired or changed proofs, and non-unicast candidates fail closed',async t=>{
  const {a,b,advance}=await fixture(t);
  a.hello(10);b.hello();
  a.send(hd(14));
  const stale=await b.challenge(b.request());
  advance(4100);
  b.send(stale);
  a.hello(11);a.send(await a.challenge(a.request()));
  assert.deepEqual([a.messages,b.messages],[[],[]]);
  advance(2300);
  const bad=Buffer.from('00000000000000000000ffff7f000001','hex');
  b.hello(11,bad);b.send(hd(14));
  assert.deepEqual([a.messages,b.messages],[[],[]]);
  advance(2300);
  b.hello();b.send(await b.challenge(b.request()));
  b.take(12);a.take(12);
  advance(2300);
  a.hello(11,Buffer.alloc(16));
  a.take(7);b.take(7);
  b.send(stale);a.send(hd(14));
  assert.deepEqual([a.messages,b.messages],[[],[]]);
});

test('An IPv4-only listener grants no claimed IPv6 across accounts and keeps IPv4 usable',async t=>{
  const {a,b}=await fixture(t,{v6:false});
  for(const p of [a,b]){
    const init=p.hello();
    p.send(hd(14));
    p.send(await p.challenge(Buffer.concat([hd(3),init.subarray(7)])));
  }
  const frame=b.take(12);a.take(12);
  assert.deepEqual(frame.subarray(19,35),Buffer.alloc(16));
  assert.equal(frame.readUInt16BE(11),a.sock.address().port);
  assert.deepEqual([a.messages,b.messages],[[],[]]);
});

test('An IPv6 proof adds one candidate without changing the verified IPv4 grant or pair keys',async t=>{
  const {a,b,advance}=await fixture(t);
  const nat=createSocket('udp4');
  nat.bind(0,'127.0.0.1');await once(nat,'listening');
  t.after(()=>nat.close());
  for(const p of [a,b]){
    const init=p.hello();
    p.send(await p.challenge(Buffer.concat([hd(3),init.subarray(7)]),nat));
  }
  const v4=b.take(12);a.take(12);
  assert.deepEqual(v4.subarray(19,35),Buffer.alloc(16));
  a.send(await a.challenge(a.request()));
  assert.deepEqual([a.messages,b.messages],[[],[]]);
  b.send(await b.challenge(b.request()));
  const dual=b.take(12);a.take(12);
  assert.deepEqual(dual.subarray(7,19),v4.subarray(7,19));
  assert.deepEqual(dual.subarray(19,35),loop);
  assert.deepEqual(dual.subarray(35,67),v4.subarray(35,67));
  advance(2300);
  a.hello(11,Buffer.alloc(16)); // Lost the IPv6 address only.
  const restored=b.take(12);a.take(12);
  assert.deepEqual(restored.subarray(7,67),v4.subarray(7,67));
  assert.deepEqual([a.messages,b.messages],[[],[]]);
});

test('Same-account IPv6 candidates remain compatible with legacy clients',async t=>{
  const {a,b}=await fixture(t,{own:true});
  a.hello(10);b.hello(10);
  assert.deepEqual(a.take(12).subarray(19,35),loop);
  assert.equal(b.take(12)[67],5);
});
