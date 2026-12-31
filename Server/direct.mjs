import {randomBytes,timingSafeEqual} from 'node:crypto';
import {createSocket} from 'node:dgram';
import {isIPv4,isIPv6} from 'node:net';
import {networkInterfaces} from 'node:os';

// HDP1 is negotiated only inside an already authorized tunnel. Registration
// datagrams carry no account identifier, tunnel ticket or traffic keys.
const magic=0x48445031;
function message(type,n){
  const b=Buffer.alloc(n);
  b.writeUInt32BE(magic);b[4]=type;
  return b;
}
function privateV4(a,b){
  return a===10&&b!==203 || a===172&&b>=16&&b<32 || a===192&&b===168;
}
function publicV4(a,b,c){
  return a>0&&a<224&&a!==10&&a!==127&&!privateV4(a,b)&&
    !(a===169&&b===254)&&!(a===100&&b>=64&&b<128)&&!(a===198&&(b===18||b===19))&&
    !['192.0.0','192.0.2','192.88.99','198.51.100','203.0.113'].includes([a,b,c].join('.'));
}
function bytes6(ip){
  if(!isIPv6(ip)||ip.includes('.')||ip.includes('%'))return;
  const [first,last]=ip.split('::'),left=first?first.split(':'):[],right=last?last.split(':'):[];
  const b=Buffer.alloc(16);
  left.forEach((word,i)=>b.writeUInt16BE(parseInt(word,16),i*2));
  right.forEach((word,i)=>b.writeUInt16BE(parseInt(word,16),16-2*(right.length-i)));
  return b;
}
function global6(b){
  if(!b)return false;
  const prefix=b.readUInt32BE(0);
  // No transition, special-purpose or documentation prefixes.
  return (b[0]&0xe0)===0x20&&prefix!==0x20010db8&&(prefix>>>9)!==(0x20010000>>>9)&&
    (prefix>>>16)!==0x2002&&(prefix>>>12)!==(0x3fff0000>>>12);
}
const local6=bytes6('::1');
// Accounts can number the same device differently.
const number=(viewer,p)=>viewer.numbers?.get(p)??p.slot;
function candidates(hello,loopback){
  const data=Buffer.alloc(28);
  const port=hello.readUInt16BE(5);
  if(port<1024)return null;
  if(privateV4(hello[7],hello[8]))hello.copy(data,6,7,11);
  data.writeUInt16BE(port,10);
  const ip=hello.subarray(11);
  if(global6(ip)||loopback&&ip.equals(local6))ip.copy(data,12);
  return data;
}

export function rendezvous({clock,eligible,sharedOwners,sharedPolicy,report,restricted,related}){
  // One pending challenge per authenticated socket. A stolen UDP token alone
  // cannot change the endpoint: the nonce must return over the original WSS.
  const pending=new Map(),pending6=new Map(),owners=new Map();
  let sock,sock6,listener6,port=0,enabled=false,loopback=false,closed=false;
  const valid=(d,now)=>d.peer.direct===d&&now<d.expiry&&eligible(d.peer);
  function families(a,b,now){
    const v4=Math.min(a.publicUntil,b.publicUntil),v6=Math.min(a.until6,b.until6);
    if(!(v4>now||v6>now))return false;
    // A grant must expire before the first proof it depends on. A new grant
    // can continue with either remaining family without exposing the other.
    return {v4:v4>now,v6:v6>now,deadline:Math.min(v4>now?v4:Infinity,v6>now?v6:Infinity)};
  }
  function sendPeer(to,from,keys,policy,ms){
    const b=policy?message(12,70+policy.access.length):message(6,67);
    b.writeUInt16BE(number(to.peer,from.peer),5);
    from.address.copy(b,7);
    if(policy?.server){
      // Only an address proven via the WSS-bound UDP challenge may cross
      // accounts. LAN candidates are useful only behind the same public IP.
      if(!policy.paths.v4)b.fill(0,7,13);
      if(!policy.paths.v6)b.fill(0,19,35);
      if(!policy.paths.v4||!to.address.subarray(0,4).equals(from.address.subarray(0,4)))
        b.fill(0,13,policy.paths.v6?17:19);
    }
    keys.copy(b,35);
    if(policy){
      b[67]=policy.server?((policy.server===to.peer?2:0)|(policy.exit?4:0)):5;
      b.writeUInt16BE(ms,68);
      b.write(policy.access,70,'ascii');
    }
    to.peer.wire.send(b);
  }
  function unlink(a,b){
    if(!a.links.delete(b))return;
    b.links.delete(a);
    for(const [to,from] of [[a,b],[b,a]]){
      const frame=message(7,7);
      frame.writeUInt16BE(number(to.peer,from.peer),5);
      to.peer.wire.send(frame);
    }
  }
  function remove(p){
    const d=p.direct;
    if(!d)return;
    p.direct=null;
    pending.delete(d.tag);
    pending6.delete(d.tag6);
    const group=owners.get(p.owner);
    group.delete(d);
    if(!group.size)owners.delete(p.owner);
    for(const other of d.links.keys())unlink(d,other);
  }
  const same={key:'own-v2',access:'all'};
  function policyFor(a,b,now){
    // An older client can neither read nor send protected packets.
    const keyed=!!a.peer.publicKey;
    if(keyed!==!!b.peer.publicKey||keyed&&!(a.peer.numbers.has(b.peer)&&b.peer.numbers.has(a.peer)))return false;
    if(a.peer.owner===b.peer.owner){
      // Older clients leave the rules between the devices of one account to the relay.
      if(restricted?.(a.peer.owner)&&!(keyed&&related(a.peer,b.peer,now)))return false;
      return a.peer.cap&&b.peer.cap?same:null;
    }
    if(a.peer.cap!==11||b.peer.cap!==11)return false;
    const paths=families(a,b,now);
    if(!paths)return false;
    const policy=sharedPolicy(a.peer,b.peer,now);
    return policy?{...policy,paths}:false;
  }
  function announce(d,now,changed=false){
    const group=owners.get(d.peer.owner);
    if(!group||!valid(d,now))return;
    const candidates=new Set([...group,...d.links.keys()]);
    if(d.peer.cap===11&&(d.publicUntil>now||d.until6>now)){
      for(const id of sharedOwners(d.peer,now)){
        for(const o of owners.get(id)||[])if(o.peer.cap===11)candidates.add(o);
      }
    }
    for(const other of candidates){
      if(other===d||d.peer.direct!==d)continue;
      let pair=d.links.get(other);
      const policy=valid(other,now)?policyFor(d,other,now):false;
      if(pair&&(pair.until<=now||policy===false||pair.policy!==policy?.key)){
        unlink(d,other);pair=null;
      }
      if(policy===false)continue;
      const ms=Math.min(12000,d.expiry-now,other.expiry-now,
        policy?.server?Math.min(policy.until,policy.paths.deadline)-now:12000);
      if(ms<1)continue;
      if(!pair){
        if(d.links.size>=64||other.links.size>=64)continue;
        // Fresh directional keys for every new pair of authenticated sockets.
        const keys=randomBytes(32);
        pair={keys,first:d,policy:policy?.key,reports:new Map(),
          reverse:Buffer.concat([keys.subarray(16),keys.subarray(0,16)])};
        d.links.set(other,pair);
        other.links.set(d,pair);
      }else if(!changed&&pair.v6===policy?.paths?.v6&&now-pair.at<3500&&pair.until-now>5000)continue;
      pair.v6=policy?.paths?.v6;
      pair.at=now;
      pair.until=now+ms;
      sendPeer(d,other,pair.first===d?pair.keys:pair.reverse,policy,ms);
      if(d.links.has(other))sendPeer(other,d,pair.first===d?pair.reverse:pair.keys,policy,ms);
    }
  }
  function control(p,frame){
    if(frame.length<5||frame.readUInt32BE(0)!==magic)return false;
    if(!enabled||closed)return true;
    const now=clock();
    let d=p.direct;
    if((frame[4]===10||frame[4]===11)&&frame.length===5){
      if(p.cap!==frame[4]){remove(p);p.cap=frame[4];}
      return true;
    }
    if(frame[4]===13&&frame.length===11&&d&&p.cap){
      const slot=frame.readUInt16BE(5),bytes=frame.readUInt32BE(7);
      if(!bytes||bytes>0x7fffffff)return true;
      for(const [other,pair] of d.links){
        if(number(p,other.peer)!==slot)continue;
        if(now-(pair.reports.get(p)??-Infinity)<3000||now>=pair.until||
            !valid(d,now)||!valid(other,now))break;
        const policy=policyFor(d,other,now);
        if(policy===false||policy?.key!==pair.policy)break;
        pair.reports.set(p,now);
        report(p.owner,bytes);
        break;
      }
      return true;
    }
    if(frame[4]===1&&frame.length===27){
      if(now<(p.nextHello||0))return true;
      p.nextHello=now+2000;
      const data=candidates(frame,loopback);
      if(!data||!eligible(p)){remove(p);return true;}
      if(d&&now>=d.expiry){remove(p);d=null;}
      if(!d){
        d=p.direct={peer:p,links:new Map(),address:Buffer.alloc(28)};
        if(!owners.has(p.owner))owners.set(p.owner,new Set());
        owners.get(p.owner).add(d);
      }
      const changed=!data.subarray(6).equals(d.address.subarray(6));
      if(data.subarray(6,12).equals(d.address.subarray(6,12))&&now<d.publicUntil)d.address.copy(data,0,0,6);
      else d.publicUntil=0;
      // The shared port and the physical IPv6 address both have to match.
      if(!data.subarray(10).equals(d.address.subarray(10))||!(now<d.until6))d.until6=0;
      pending6.delete(d.tag6);
      d.tag6=d.probe6=null;
      d.address=data;d.expiry=now+12000;
      pending.delete(d.tag);
      d.probe=null;
      const init=message(2,23);
      init.writeUInt16BE(port,5);
      if(port){
        randomBytes(16).copy(init,7);
        d.tag=init.toString('hex',7);
        pending.set(d.tag,d);
      }
      p.wire.send(init);
      announce(d,now,changed);
    }else if(frame[4]===5&&frame.length===21&&d?.probe&&d.probe.until>now&&
      timingSafeEqual(frame.subarray(5),d.probe.nonce)&&valid(d,now)){
      const changed=!d.address.subarray(0,6).equals(d.probe.address);
      d.probe.address.copy(d.address,0);
      d.probe=null;d.publicUntil=now+15000;
      if(changed)announce(d,now,true);
    }else if(frame[4]===14&&frame.length===5&&sock6&&d&&!d.tag6&&p.cap===11&&valid(d,now)){
      // One request per HELLO. A legacy client never receives a new opcode.
      const ip=d.address.subarray(12);
      if(!(loopback?ip.equals(local6):global6(ip)))return true;
      const init=message(15,39);
      init.writeUInt16BE(port,5);
      listener6.copy(init,7);
      randomBytes(16).copy(init,23);
      d.tag6=init.toString('hex',23);
      d.request6=now+4000;
      pending6.set(d.tag6,d);
      p.wire.send(init);
    }else if(frame[4]===18&&frame.length===21&&d?.probe6&&d.probe6.until>now&&
      timingSafeEqual(frame.subarray(5),d.probe6.nonce)&&valid(d,now)){
      const changed=!(d.until6>now);
      d.probe6=null;d.until6=now+15000;
      if(changed)announce(d,now);
    }
    return true;
  }
  function receive(bytes,remote){
    if(!sock||bytes.length!==21||bytes.readUInt32BE(0)!==magic||bytes[4]!==3||
       !isIPv4(remote.address)||remote.port<1024)return;
    const d=pending.get(bytes.toString('hex',5)),now=clock();
    if(!d||d.expiry<=now)return;
    const addr=remote.address.split('.').map(Number);
    if(!publicV4(...addr)&&!(loopback&&remote.address==='127.0.0.1'))return;
    pending.delete(d.tag);
    const address=Buffer.alloc(6);address.set(addr);address.writeUInt16BE(remote.port,4);
    const answer=message(4,21);
    randomBytes(16).copy(answer,5);
    d.probe={address,nonce:answer.subarray(5),until:now+4000};
    sock.send(answer,remote.port,remote.address,()=>{});
  }
  function receive6(bytes,remote){
    if(!sock6||bytes.length!==21||bytes.readUInt32BE(0)!==magic||bytes[4]!==16)return;
    const d=pending6.get(bytes.toString('hex',5)),now=clock();
    if(!d||d.expiry<=now||d.request6<=now||d.address.readUInt16BE(10)!==remote.port||
      !bytes6(remote.address)?.equals(d.address.subarray(12)))return;
    pending6.delete(d.tag6);
    const answer=message(17,21);
    randomBytes(16).copy(answer,5);
    d.probe6={nonce:answer.subarray(5),until:now+4000};
    sock6.send(answer,remote.port,remote.address,()=>{});
  }
  function sweep(){
    const now=clock();
    for(const group of owners.values())for(const d of group){
      if(!valid(d,now)){remove(d.peer);continue;}
      for(const [other,pair] of d.links){
        if(pair.first!==d)continue;
        const policy=policyFor(d,other,now);
        if(pair.until<=now||policy===false||policy?.key!==pair.policy)unlink(d,other);
      }
    }
  }
  function stop6(){
    const current=sock6;sock6=null;listener6=null;
    pending6.clear();
    try{current?.close()}catch{}
  }
  function stopSocket(){
    stop6();
    const current=sock;sock=null;port=0;
    pending.clear();
    try{current?.close()}catch{}
  }
  async function listen(number,host='0.0.0.0',host6){
    if(closed||enabled)throw new Error('Direct listener state');
    const udp=createSocket('udp4');
    sock=udp;
    loopback=host==='127.0.0.1';
    try{
      await new Promise((resolve,reject)=>{
        udp.once('error',reject);
        udp.bind(number,host,resolve);
      });
      port=udp.address().port;
      udp.on('error',stopSocket);
      udp.on('message',receive);
      udp.unref();
    }catch(e){stopSocket();throw e;}
    // Bind one actual unicast address so challenges originate at the exact
    // authenticated WSS-advertised endpoint. Never widen a private listener.
    try{
      if(host6===undefined&&host==='0.0.0.0'){
        host6=Object.values(networkInterfaces()).flat().find(a=>a&&!a.internal&&global6(bytes6(a.address)))?.address;
      }
      if(host6){
        const address=bytes6(host6);
        if(loopback?address?.equals(local6):global6(address)){
          const udp6=createSocket({type:'udp6',ipv6Only:true});
          sock6=udp6;
          await new Promise((resolve,reject)=>{
            udp6.once('error',reject);
            udp6.bind(port,host6,resolve);
          });
          listener6=address;
          udp6.on('error',stop6);
          udp6.on('message',receive6);
          udp6.unref();
        }
      }
    }catch{stop6();} // IPv4 and the WSS relay stay available independently.
    enabled=true;
    return port;
  }
  function close(){
    closed=true;stopSocket();owners.clear();
  }
  return {control,remove,sweep,listen,close,get port(){return port},get ipv6(){return !!listener6}};
}
