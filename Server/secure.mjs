// End-to-end protected traffic. Devices encrypt every packet for the recipient with
// WireGuard. The relay knows who sends how much to whom, and can read nothing else.
// The receiving device enforces the rules that it gets from here.
const magic=0x48445031;
const PEER=1; // Kind 2 is reserved for visitors of a published service. Nothing accepts it yet.
const maxFrame=1364,maxPorts=430; // One control message has to fit the frame limit of the clients.
export const validKey=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);

export function createSecure({active,permitted,sharedGrant,sharedOwners,access,parseAccess,traffic,clock,exitUdpPort,views}){
  const usable=g=>g&&(g.access!=='none'||g.exitNode);
  // What client may start at server. Null means nothing.
  function rules(client,server,now){
    if(client.owner===server.owner){
      if(!access.restricted(client.owner))return {flags:7,ports:[]};
      const granted=access.granted(client.owner,client.id,server.id);
      return granted&&(granted.all?{flags:7,ports:[]}:{flags:2,ports:granted.ports});
    }
    const grant=sharedGrant(server,client,now);
    if(!usable(grant))return null;
    const flags=(grant.access==='all'?1:0)|(grant.exitNode?4:0);
    return {flags,ports:['all','none'].includes(grant.access)?[]:parseAccess(grant.access)};
  }
  const related=(a,b,now=clock())=>!!(rules(a,b,now)||rules(b,a,now));
  // Each account numbers the devices in its own way. Fixed while both are connected.
  const seen=(viewer,p)=>views.number(viewer.owner,p.id,p.slot);
  function describe(to,peer,{flags,ports}){
    const list=ports.flatMap(r=>r.ports.map(port=>[r.proto==='tcp'?6:17,port]))
      .filter(([proto,port])=>proto!==17||port!==exitUdpPort).slice(0,maxPorts);
    const b=Buffer.alloc(58+3*list.length);
    b.writeUInt32BE(magic);b[4]=30;b.writeUInt16BE(to.numbers.get(peer)??seen(to,peer),5);
    b.writeUInt16BE(seen(peer,to),7);b.writeUInt16BE(peer.address,9);
    b.write(peer.id,11,'hex');b.write(peer.publicKey,23,'hex');
    b[55]=flags;b.writeUInt16BE(list.length,56);
    list.forEach(([proto,port],i)=>{b[58+3*i]=proto;b.writeUInt16BE(port,59+3*i);});
    return b;
  }
  function forget(to,peer){
    const b=Buffer.alloc(7);
    b.writeUInt32BE(magic);b[4]=31;b.writeUInt16BE(to.numbers.get(peer),5);
    // A blocked socket keeps the entry, and the next sweep repeats it.
    if(!to.wire.send(b))return;
    to.granted.delete(to.numbers.get(peer));
    to.numbers.delete(peer);
  }
  function tell(to,peer,now){
    const inbound=rules(peer,to,now);
    if(!inbound&&!rules(to,peer,now))return false;
    const b=describe(to,peer,inbound||{flags:0,ports:[]}),slot=b.readUInt16BE(5),known=to.granted.get(slot);
    // The number still belongs to a peer that has gone. The next sweep tries again.
    if(known&&known.peer!==peer)return true;
    if(!known?.bytes.equals(b)&&to.wire.send(b)){
      to.granted.set(slot,{peer,bytes:b});
      to.numbers.set(peer,slot);
    }
    return true;
  }
  function peers(){
    const owners=new Map();
    for(const p of active.values())if(p.publicKey&&permitted(p)){
      if(!owners.has(p.owner))owners.set(p.owner,[]);
      owners.get(p.owner).push(p);
    }
    return p=>[p.owner,...sharedOwners(p,clock())].flatMap(id=>owners.get(id)||[]).filter(o=>o!==p);
  }
  function join(p){
    if(!p.publicKey)return;
    const now=clock();
    for(const other of peers()(p)){tell(p,other,now);tell(other,p,now);}
  }
  function leave(p){
    for(const other of active.values())if(other!==p&&other.numbers?.has(p))forget(other,p);
  }
  function sweep(){
    const now=clock(),others=peers();
    for(const p of active.values()){
      if(!p.publicKey)continue;
      const current=new Set();
      if(permitted(p))for(const other of others(p))if(tell(p,other,now))current.add(other);
      for(const peer of [...p.numbers.keys()])if(!current.has(peer))forget(p,peer);
    }
  }
  // True when the frame was one of these, delivered or not.
  function forward(p,frame,drop){
    if(frame[0]!==0x10)return false;
    if(!p.publicKey||frame[1]!==PEER||frame.length<36||frame.length>maxFrame||
      frame[4]<1||frame[4]>4||frame[5]||frame[6]||frame[7])return true;
    const target=p.granted.get(frame.readUInt16BE(2))?.peer;
    if(!target||active.get(target.slot)!==target||!target.numbers.has(p))return true;
    if(!permitted(p)){drop(p);return true;}
    if(!permitted(target)){drop(target);return true;}
    const now=clock();
    // The authenticated sender, never one that the frame claims.
    frame.writeUInt16BE(target.numbers.get(p),2);
    if(target.owner===p.owner){
      if(related(p,target,now)&&traffic.tunnel(p.owner,frame.length))target.wire.send(frame);
      return true;
    }
    // The content does not show which of two mutual shares it uses. The metered one pays.
    const grants=[sharedGrant(target,p,now),sharedGrant(p,target,now)].filter(usable);
    const grant=grants.find(g=>g.quotaMiB||g.rateKiB)||grants[0];
    if(grant)traffic.sharedTunnel(p.owner,target.owner,grant,frame.length,()=>target.wire.send(frame));
    return true;
  }
  return {join,leave,sweep,forward,related};
}
