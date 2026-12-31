// Test the actual APK asset. These channels only exchange local memory.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {randomBytes} from 'node:crypto';

const source=readFileSync(new URL('../app/src/main/assets/peer.js',import.meta.url),'utf8');
function pair(){
  const channels=[0,1].map(i=>({
    label:'text',ordered:true,bufferedAmount:0,
    send(data){channels[1-i].onmessage({data})},close(){}
  }));
  const endpoints=channels.map(channel=>{
    const c={atob,btoa,Uint8Array,ArrayBuffer,TextDecoder,TextEncoder,setTimeout,
      RTCPeerConnection:class {
        createDataChannel(label){assert.equal(label,'text');return channel}
        async createOffer(){return {sdp:'v=0 test'}}
        async setLocalDescription(d){this.localDescription=d}
        close(){}
      }};
    runInNewContext(source,c);
    const send=(op,args={})=>JSON.parse(JSON.stringify(c.peerCommand({op,...args}).events));
    send('start',{host:true,servers:[]});
    channel.onopen();assert.equal(send('poll')[0].type,'open');
    return send;
  });
  return {a:endpoints[0],b:endpoints[1],channels};
}
const {a,b,channels}=pair();
const msg='文字与表情 🙂';
assert.deepEqual(a('text',{value:msg}),[{type:'sent',value:msg}]);
assert.deepEqual(b('poll'),[{type:'message',value:msg}]);
function offer(name,size){
  assert.deepEqual(a('offer',{name,size}),[]);
  assert.deepEqual(b('poll'),[{type:'offer',name,size}]);
}
offer('已拒绝.txt',12);
b('decline');
assert.equal(a('poll')[0].type,'declined');
for(const size of [1,16384,16385,1048576]){
  const data=randomBytes(size);
  offer('测试 😄.txt',size);
  b('accept');
  let [event]=a('poll');
  let offset=0;
  while(offset<size){
    assert.deepEqual(event,{type:'next',offset});
    const part=data.subarray(offset,offset+16384);
    [event]=a('chunk',{offset,data:part.toString('base64')});
    offset+=part.length;
  }
  assert.equal(event.type,'finished');
  assert.equal(b('poll')[0].type,'ready');
  const result=[];
  for(let i=0;i<size;i+=16384) {
    const [e]=b('read');
    assert.equal(e.offset,i);
    result.push(Buffer.from(e.data,'base64'));
  }
  assert.ok(data.equals(Buffer.concat(result)));
}
channels[0].send(new Uint8Array([2,42]).buffer);
assert.equal(b('poll')[0].type,'failed');
const p=pair();
p.a('offer',{name:'too-large',size:1048577});
assert.equal(p.b('poll')[0].type,'failed');
console.log('Android direct-channel asset passed (text, rejection, chunk boundaries, 1 MiB, invalid frames).');

// Each side runs the shipped script in a separate VM with paired fake RTC channels.
function servicePair(mode){
  const pcs=[],channels=[];
  function side(i){
    const context={atob,btoa,Uint8Array,ArrayBuffer,TextDecoder,TextEncoder,setTimeout,
      RTCPeerConnection:class {
        constructor(){pcs[i]=this}
        createDataChannel(label){
          const ch=[0,1].map(n=>({label,ordered:true,readyState:'connecting',bufferedAmount:0,
            send(data){ch[1-n].onmessage({data})},
            close(){this.readyState='closed';ch[1-n].onclose?.()}
          }));
          channels.push(ch);
          pcs[1-i].ondatachannel({channel:ch[1-i]});
          return ch[i];
        }
        async createOffer(){return {}}
        async setLocalDescription(){}
        close(){}
      }};
    runInNewContext(source,context);
    const send=(op,args={})=>JSON.parse(JSON.stringify(context.peerCommand({op,...args}).events));
    send('start',{host:i===0,mode,port:4040,servers:[]});
    return send;
  }
  const guest=side(1),host=side(0);
  function open(label){
    for (const c of channels.at(-1)) {
      assert.equal(c.label,label);c.readyState='open';c.onopen();
    }
  }
  open(mode+':4040');
  for (const side of [host,guest]) assert.equal(side('poll')[0].type,'open');
  return {host,guest,open,channels};
}
for(const mode of ['tcp','udp']){
  const {host,guest,open,channels}=servicePair(mode);
  let clientId=0,providerId=0;
  if (mode==='tcp'){
    clientId=33;
    assert.equal(guest('connect',{id:clientId})[0].type,'ack');
    open('stream');
    assert.deepEqual(guest('poll'),[{type:'stream',id:clientId}]);
    const [event]=host('poll');
    assert.equal(event.type,'stream');providerId=event.id;
  }
  for (const [from,to,id,dest] of [[guest,host,clientId,providerId],[host,guest,providerId,clientId]]){
    for (const data of [randomBytes(16384).toString('base64'),...(mode==='tcp'?['']:[])]) {
      assert.equal(from('packet',{id,data})[0].type,'ack');
      assert.deepEqual(to('poll'),[{type:'packet',id:dest,data}]);
    }
  }
  channels.at(-1)[1].send(new Uint8Array(16385).buffer);
  assert.equal(host('poll')[0].type,'failed');
}
console.log('Android WebRTC service assets passed (TCP, half-close, UDP, malformed oversized frame).');
