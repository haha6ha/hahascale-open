import test from 'node:test';
import {setTimeout as sleep} from 'node:timers/promises';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {upgradeWire} from '../tunnel-wire.mjs';

const headers={
  host:'control.example.test',connection:'keep-alive, Upgrade',upgrade:'WebSocket',
  'sec-websocket-key':'dGhlIHNhbXBsZSBub25jZQ==','sec-websocket-version':'13'
};
class Socket extends EventEmitter {
  writable=true;
  writableLength=0;
  writes=[];
  pause(){this.paused=true;}
  resume(){this.paused=false;}
  setTimeout(n){assert.equal(n,0);}
  write(bytes){this.writes.push(Buffer.from(bytes));return !this.full;}
  end(bytes){this.write(bytes);this.writable=false;this.destroy();}
  destroy(){if(!this.destroyed){this.destroyed=true;this.emit('close');}}
}
function masked(op,payload=[],fin=true){
  const bytes=Buffer.from(payload),n=bytes.length;
  const header=[op|(fin?128:0),...(n<=125?[n|128]:[254,n>>8,n&255])];
  const mask=[1,3,6,9];
  return Buffer.concat([Buffer.from([...header,...mask]),bytes.map((v,i)=>v^mask[i&3])]);
}
async function open(t,{head=Buffer.alloc(0),receive,pace}={}){
  const socket=new Socket(),packets=[];
  let lost=0;
  const peer=upgradeWire({method:'GET',headers,httpVersion:'1.1'},socket,head,{
    onBinary:receive || (b=>packets.push(b)),onClose:()=>lost++,pace
  });
  assert.ok(peer);
  t.after(()=>peer.close());
  assert.equal(packets.length,0);
  assert.match(socket.writes.shift().toString(),/^HTTP\/1\.1 101 .*\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK\+xOo=\r\n\r\n$/);
  await new Promise(resolve=>process.nextTick(resolve));
  return {peer,socket,packets,lost:()=>lost,push:b=>socket.emit('data',b)};
}
test('WebSocket rejects malformed handshakes without registering a peer',()=>{
  for(const patch of [{method:'POST'},{httpVersion:'1.0'},{host:''},{upgrade:'h2c'},{connection:'x-upgrade'},
    {'sec-websocket-key':'short'},{'sec-websocket-key':'dGhlIHNhbXBsZSBub25jZR=='},
    {'sec-websocket-version':'12'},{'content-length':'5'},{'transfer-encoding':'chunked'}]){
    const socket=new Socket();
    const peer=upgradeWire({method:'GET',httpVersion:'1.1',...patch,headers:{...headers,...patch}},socket,null,
      {onBinary:assert.fail,onClose:assert.fail});
    assert.equal(peer,null);
    assert.equal(socket.destroyed,true);
    assert.match(socket.writes[0].toString(),patch['sec-websocket-version']?/^HTTP\/1\.1 426 /:/^HTTP\/1\.1 400 /);
  }
});
test('WebSocket consumes partial upgrade head, split/coalesced frames and writes unmasked binary',async t=>{
  const first=masked(2,[1,2,3]);
  const {peer,socket,push,packets}=await open(t,{head:first.subarray(0,4)});
  assert.equal(socket.paused,false);
  push(first.subarray(4));
  const packet=Buffer.alloc(2048,7);
  for(const byte of masked(2,packet))push(Buffer.of(byte));
  const many=Array.from({length:350},(_,i)=>Buffer.alloc(i%175,i));
  push(Buffer.concat(many.map(b=>masked(2,b))));
  assert.deepEqual(packets,[Buffer.of(1,2,3),packet,...many]);
  assert.equal(peer.send(packet),true);
  assert.deepEqual(socket.writes[0],Buffer.concat([Buffer.of(0x82,126,8,0),packet]));
  assert.equal(peer.send(Buffer.alloc(2049)),false);
  assert.equal(peer.send('x'),false);
  assert.equal(peer.send(Buffer.from('hi')),true);
  assert.deepEqual(socket.writes[1],Buffer.of(0x82,2,104,105));
});
test('WebSocket reassembles a fragmented packet with interleaved ping and echoes close once',async t=>{
  const {peer,socket,push,packets,lost}=await open(t,{head:masked(2,'first',false)});
  push(Buffer.concat([masked(0,' mid',false),masked(9,'ping'),masked(0,' end')]));
  assert.deepEqual(packets,[Buffer.from('first mid end')]);
  assert.deepEqual(socket.writes[0],Buffer.of(0x8a,4,112,105,110,103));
  push(Buffer.concat([masked(8,[3,232]),masked(2,'ignored')]));
  assert.deepEqual(socket.writes[1],Buffer.of(0x88,2,3,232));
  assert.equal(peer.send(Buffer.alloc(1)),false);
  peer.close();socket.emit('end');socket.emit('close');
  assert.equal(packets.length,1);assert.equal(lost(),1);
});
test('WebSocket closes early on invalid or oversized messages and unsupported text',async t=>{
  for(const [input,code] of [
    [Buffer.of(0x82,1,1),1002],[Buffer.of(0xc2,128),1002],[masked(3),1002],[masked(0),1002],
    [masked(1,'text'),1003],[masked(9,[],false),1002],[masked(9,Buffer.alloc(126)),1002],
    [Buffer.of(0x82,254,0,125),1002],[Buffer.of(0x82,254,8,1),1009],[Buffer.of(0x82,255),1009],
    [Buffer.concat([masked(2,[0],false),masked(2)]),1002],
    [Buffer.concat([masked(2,Buffer.alloc(2048),false),masked(0,[1])]),1009],
    [masked(8,[1]),1002],[masked(8,[3,237]),1002],[masked(8,[3,232,255]),1007]
  ]){
    const {socket,push,packets,lost}=await open(t);
    push(input);
    assert.equal(lost(),1);
    assert.equal(packets.length,0);
    assert.equal(socket.writes[0].readUInt16BE(2),code);
  }
});
test('WebSocket drops on backpressure until drain, handles disconnects and callback errors',async t=>{
  const {socket,peer,lost}=await open(t);
  socket.full=true;
  assert.ok(peer.send(Buffer.of(1)));
  assert.equal(peer.send(Buffer.of(2)),false);
  assert.equal(socket.writes.length,1);
  socket.full=false;socket.emit('drain');
  assert.ok(peer.send(Buffer.of(3)));
  socket.writableLength=128*1024;
  assert.equal(peer.send(Buffer.of(4)),false);
  assert.equal(lost(),1);
  const b=await open(t,{receive:()=>{throw new Error('test');}});
  b.push(masked(2,'x'));
  assert.equal(b.lost(),1);
  assert.equal(b.socket.writes[0].readUInt16BE(2),1011);
  for(const event of ['error','end','close']){
    const c=await open(t);
    c.socket.emit(event);
    assert.equal(c.lost(),1);
    assert.equal(c.socket.listenerCount('data'),0);
  }
});
test('WebSocket sends 12-second challenges and times out a missing or incorrect pong after 30s',async t=>{
  t.mock.timers.enable({apis:['setInterval','setTimeout']});
  const {push,socket,lost}=await open(t);
  t.mock.timers.tick(12000);
  const first=socket.writes[0];
  assert.deepEqual(first.subarray(0,2),Buffer.of(0x89,8));
  push(masked(10,first.subarray(2)));
  t.mock.timers.tick(12000);
  push(masked(10,'bad'));
  t.mock.timers.tick(29999);
  assert.equal(lost(),0);
  t.mock.timers.tick(1);
  assert.equal(lost(),1);
  const count=socket.writes.length;
  t.mock.timers.tick(60000);
  assert.equal(socket.writes.length,count);
});

test('WebSocket lets the sender wait and loses nothing, also at the start',async t=>{
  let late=30;
  const {socket,packets}=await open(t,{head:masked(2,[1]),pace:()=>late});
  assert.equal(socket.paused,true);assert.equal(packets.length,0);
  late=0;await sleep(60);
  assert.equal(socket.paused,false);assert.deepEqual(packets.map(b=>[...b]),[[1]]);
  late=30;socket.emit('data',masked(2,[2]));
  assert.equal(socket.paused,true);
  socket.destroy();late=0;await sleep(60);
  assert.equal(packets.length,1);
});
