import {randomBytes} from 'node:crypto';
import {isIPv4} from 'node:net';
import {upgradeWire} from './tunnel-wire.mjs';
import {rendezvous} from './direct.mjs';
import {createSecure,validKey} from './secure.mjs';

// Only these private pools can be routed. No host sockets, DNS, public or subnet forwarding.
const subnet = 0x0acb0000; // 10.203.0.0/16
const mesh6Prefix=Buffer.from('fd73686168610000000000000000','hex'); // fd73:6861:6861::/112
const echoSlot=65534,echoPort=39991; // 10.203.255.254 is never allocated to a device
export const mtu = 1280;
// Health and ticket validation must report the same platform set.
const platforms=Object.freeze(['Android','Linux','Windows','iOS','iPadOS','macOS']);
export const exitUdpPort = 48373; // ExitWire.PORT, reserved for explicit exit sessions
const ipv6=n=>'fd73:6861:6861::'+n.toString(16);
const ipText=n=>'10.203.'+(n>>8)+'.'+(n&255);
function addressNumber(ip){
  if(typeof ip!=='string'||!isIPv4(ip)||!ip.startsWith('10.203.'))return 0;
  const [, ,hi,lo]=ip.split('.').map(Number);
  const slot=hi*256+lo;
  return slot>0&&slot<echoSlot?slot:0;
}
function destination6(frame,source){
  const n=frame.length;
  // No extension headers, fragmentation, routing directives or other subnets.
  if(n<48||n>mtu||!frame[7]||frame.readUInt16BE(4)!==n-40||
     !frame.subarray(8,22).equals(mesh6Prefix)||!frame.subarray(24,38).equals(mesh6Prefix)||
     frame.readUInt16BE(22)!==source||source<1||source>=echoSlot)return 0;
  const dst=frame.readUInt16BE(38),proto=frame[6];
  if(dst<1||dst>=echoSlot||dst===source)return 0;
  if(proto===6){
    if(n<60||(frame[52]>>4)<5||40+4*(frame[52]>>4)>n)return 0;
  }else if(proto===17){
    if(frame.readUInt16BE(44)!==n-40||!frame.readUInt16BE(46)||
       frame.readUInt16BE(40)===exitUdpPort||frame.readUInt16BE(42)===exitUdpPort)return 0;
  }else if(proto===58){
    if(![128,129].includes(frame[40])||frame[41]!==0)return 0;
  }else return 0;
  return checksum(frame,8,n,proto+n-40)===0?dst:0;
}
export function destination(frame,source){
  if(Buffer.isBuffer(frame)&&frame[0]>>4===6)return destination6(frame,source);
  if(!Buffer.isBuffer(frame)||frame.length<20||frame.length>mtu+48||frame[0]!==0x45||
     frame.readUInt16BE(2)!==frame.length||frame.readUInt32BE(12)!==subnet+source||
     (frame.readUInt16BE(6)&0xbfff)!==0||frame[8]===0)return 0;
  const dst=frame.readUInt32BE(16)-subnet;
  if(dst<1||dst>=65535||dst===source)return 0;
  const proto=frame[9];
  // Only ExitWire data can carry an entire 1280-byte IP packet plus the
  // 48-byte outer envelope. Mesh MTU stays unchanged.
  if(frame.length>mtu){
    if(proto!==17||frame.readUInt16BE(20)!==exitUdpPort||frame.readUInt16BE(22)!==exitUdpPort)return 0;
    const kind=exitKind(frame);
    if((kind!==UP&&kind!==DOWN)||!validExitData(frame.subarray(48),kind===UP?source:dst,kind===UP))return 0;
  }
  if(proto===6){
    if(frame.length<40||(frame[32]>>4)<5||20+4*(frame[32]>>4)>frame.length)return 0;
  }else if(proto===17){
    if(frame.length<28||frame.readUInt16BE(24)!==frame.length-20)return 0;
  }else if(proto===1){
    if(frame.length<28||![0,8].includes(frame[20])||frame[21]!==0)return 0;
  }else return 0;
  return dst;
}

// Include a zero-padded final octet for odd-length UDP and TCP data.
// The consecutive address words precede the datagram; add protocol and length
// separately to complete its IPv4 pseudo-header.
function checksum(bytes,start,end,sum=0){
  let i=start;
  for(;i+1<end;i+=2)sum+=bytes.readUInt16BE(i);
  if(i<end)sum+=bytes[i]<<8;
  while(sum>65535)sum=(sum&65535)+(sum>>>16);
  return (~sum)&65535;
}
function echoReply(frame){
  // destination() already checked the sender, IHL, lengths and fragment bits.
  // latin1 preserves the high bit, unlike Buffer's permissive ASCII decoding.
  if(frame.length!==70 || frame[9]!==17 || !frame.readUInt16BE(20) ||
     frame.readUInt16BE(22)!==echoPort || !/^HAHA-PING-[0-9a-f]{32}$/.test(frame.toString('latin1',28)) ||
     checksum(frame,0,20)!==0)return null;
  const pseudo=17+frame.length-20;
  // A zero UDP checksum means omitted for IPv4. Always supply one in replies.
  if(frame.readUInt16BE(26)!==0 && checksum(frame,12,frame.length,pseudo)!==0)return null;
  const reply=Buffer.from(frame);
  frame.copy(reply,12,16,20);frame.copy(reply,16,12,16);
  frame.copy(reply,20,22,24);frame.copy(reply,22,20,22);
  reply[8]=64;
  reply.writeUInt16BE(0,10);reply.writeUInt16BE(checksum(reply,0,20),10);
  reply.writeUInt16BE(0,26);
  reply.writeUInt16BE(checksum(reply,12,reply.length,pseudo)||65535,26);
  return reply;
}

// A share is directional. Only the receiver may open connections. For TCP
// verify the handshake before carrying regular ACK/data in either direction.
// Return the next state without mutating the live one until delivery succeeds.
function tcpState(frame,previous,reply,now,offset){
  const flags=frame[offset+13],syn=flags&2,ack=flags&16,rst=flags&4,fin=flags&1;
  const next=(frame.readUInt32BE(offset+4)+1+frame.length-offset-4*(frame[offset+12]>>4))>>>0;
  const acknowledges=frame.readUInt32BE(offset+8);
  if(syn){
    if(rst||fin)return;
    if(!reply&&!ack)return {stage:'syn',clientNext:next,until:now+30000};
    if(reply&&ack&&previous.stage!=='open'&&acknowledges===previous.clientNext)
      return {stage:'synack',clientNext:previous.clientNext,serverNext:next,until:previous.until};
    return;
  }
  if(!previous)return;
  if(rst)return {closed:true};
  if(!ack)return;
  if(previous.stage!=='open'&&(reply||previous.stage!=='synack'||acknowledges!==previous.serverNext))return;
  const closing=fin||previous.closing;
  return {stage:'open',closing,until:previous.closing?previous.until:now+(closing?15000:300000)};
}

// Cross-account ExitWire runs only between a grantee and the explicitly
// shared node. Keep discovery separate from the selected 12-second lease.
const FIND=1,OFFER=2,HELLO=3,READY=4,UP=5,DOWN=6;
function remoteIPv4(ip){
  const a=ip>>>24,b=ip>>>16&255,net=ip>>>8;
  return a>0&&a<224&&a!==10&&a!==127&&
    !(a===100&&b>=64&&b<=127)&&!(a===169&&b===254)&&!(a===172&&b>=16&&b<=31)&&
    !(a===192&&b===168)&&!(a===198&&(b===18||b===19))&&
    net!==0xc00000&&net!==0xc00002&&net!==0xc05863&&net!==0xc63364&&net!==0xcb0071&&ip!==0xa83f8110;
}
// Only native global unicast. Exclude IETF special, documentation,
// transition and retired ranges, and ISATAP embedded IPv4 destinations.
function remoteIPv6(p,i){
  const hi=p.readUInt32BE(i);
  return hi>>>29===1 && hi>>>9!==(0x20010000>>>9) && hi!==0x20010db8 &&
    hi>>>16!==0x2002 && hi>>>16!==0x3ffe && hi>>>12!==0x3fff0 &&
    (p.readUInt32BE(i+8)&0xfdffffff)!==0x5efe;
}
function validExitIPv6(p,slot,up){
  const n=p.length,local=up?8:24;
  if(n<48||n>mtu||p.readUInt16BE(4)!==n-40||!p[7]||
    !p.subarray(local,local+14).equals(mesh6Prefix)||p.readUInt16BE(local+14)!==slot||
    !remoteIPv6(p,up?24:8)||!p.readUInt16BE(40)||!p.readUInt16BE(42))return false;
  // No extension or fragment headers. IPv6 UDP checksums are mandatory.
  if(p[6]===6){
    if(n<60||(p[52]>>4)<5||40+4*(p[52]>>4)>n)return false;
  }else if(p[6]===17){
    if(p.readUInt16BE(44)!==n-40||!p.readUInt16BE(46))return false;
  }else return false;
  return checksum(p,8,n,p[6]+n-40)===0;
}
function validExitData(packet,slot,up){
  if(packet[0]>>>4===6)return validExitIPv6(packet,slot,up);
  const n=packet.length;
  if(n<28||n>mtu||packet[0]!==0x45||packet.readUInt16BE(2)!==n||!packet[8]||
     (packet.readUInt16BE(6)&0xbfff)||checksum(packet,0,20)!==0||
     packet.readUInt32BE(up?12:16)!==subnet+slot||!remoteIPv4(packet.readUInt32BE(up?16:12))||
     !packet.readUInt16BE(20)||!packet.readUInt16BE(22))return false;
  const proto=packet[9];
  if(proto===6){
    if(n<40||(packet[32]>>4)<5||20+4*(packet[32]>>4)>n)return false;
  }else if(proto===17){
    if(packet.readUInt16BE(24)!==n-20)return false;
    if(!packet.readUInt16BE(26))return true;
  }else return false;
  return checksum(packet,12,n,proto+n-20)===0;
}
function exitKind(frame){
  const n=frame.length,kind=frame[31];
  if(n<48||frame[28]!==72||frame[29]!==88||frame[30]!==1||
     kind<FIND||kind>DOWN||(kind<=READY)!==(n===48)||
     !frame.readUInt16BE(26)||checksum(frame,0,20)!==0||checksum(frame,12,n,17+n-20)!==0)return 0;
  return kind;
}

export function createTunnel({db,one,all,run,clock,uid,hash,iso,origin,connectOrigin,requireThat:check,text,admin,traffic,parseAccess,enrolled,access,views}){
  db.exec('CREATE TABLE IF NOT EXISTS tunnel_nodes (slot INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, owner TEXT NOT NULL REFERENCES users, identity TEXT NOT NULL, name TEXT NOT NULL, os TEXT NOT NULL, seen INTEGER NOT NULL, UNIQUE(owner,identity))');
  // Existing registrations predate version reporting. Empty means unreported.
  if(!all('PRAGMA table_info(tunnel_nodes)').some(c=>c.name==='clientVersion')){
    db.exec("ALTER TABLE tunnel_nodes ADD COLUMN clientVersion TEXT NOT NULL DEFAULT ''");
  }
  const hosts=[origin,connectOrigin].filter(Boolean).map(url=>new URL(url).host);
  // Capability is session-bound. Old clients may close on an unknown IP
  // version, so only send these frames to explicit participants.
  if(!all('PRAGMA table_info(tunnel_nodes)').some(c=>c.name==='meshIPv6')){
    db.exec("ALTER TABLE tunnel_nodes ADD COLUMN meshIPv6 INTEGER NOT NULL DEFAULT 0");
  }
  // The devices of an account sign these keys, also while a device is offline.
  db.exec('CREATE TABLE IF NOT EXISTS tunnel_keys(node TEXT PRIMARY KEY REFERENCES tunnel_nodes(id) ON DELETE CASCADE, key TEXT NOT NULL)');
  // Keep the durable node row and its installation identity independent from
  // the 16-bit address used in relay packets and direct coordination. Both
  // client address families currently encode that same 16-bit value.
  db.exec(`CREATE TABLE IF NOT EXISTS tunnel_addresses (
    address INTEGER PRIMARY KEY CHECK(address BETWEEN 1 AND 65533),
    node TEXT NOT NULL, owner TEXT NOT NULL, untilMs INTEGER);
    CREATE UNIQUE INDEX IF NOT EXISTS tunnelCurrent ON tunnel_addresses(node) WHERE untilMs IS NULL;
    CREATE INDEX IF NOT EXISTS tunnelRetiring ON tunnel_addresses(untilMs) WHERE untilMs IS NOT NULL;
    CREATE TABLE IF NOT EXISTS tunnel_revocations (
      owner TEXT NOT NULL, identity TEXT NOT NULL, PRIMARY KEY(owner,identity));`);
  const assigned='SELECT n.id,n.owner,n.identity,n.name,n.os,n.seen,n.clientVersion,n.meshIPv6,a.address AS slot '+
    'FROM tunnel_nodes n JOIN tunnel_addresses a ON a.node=n.id AND a.owner=n.owner AND a.untilMs IS NULL ';
  function allocate(node,owner,preferred){
    // Normally the original auto-incremented number is still available.
    // A manual assignment must never advance the SQLite row sequence.
    let slot=preferred;
    if(slot>=echoSlot||one('SELECT 1 FROM tunnel_addresses WHERE address=?',slot)){
      slot=one('SELECT MIN(candidate) slot FROM (SELECT 1 candidate UNION ALL SELECT address+1 FROM tunnel_addresses) '+
        'WHERE candidate<? AND NOT EXISTS(SELECT 1 FROM tunnel_addresses WHERE address=candidate)',echoSlot).slot;
    }
    check(slot,503,'组网地址已用完。');
    run('INSERT INTO tunnel_addresses(address,node,owner) VALUES(?,?,?)',slot,node,owner);
  }
  admin.transaction(()=>{
    run('DELETE FROM tunnel_addresses WHERE untilMs<=?',clock());
    // Backfill old installations once. A restart never reassigns a live lease.
    for(const row of all('SELECT id,owner,slot FROM tunnel_nodes WHERE NOT EXISTS '+
      '(SELECT 1 FROM tunnel_addresses WHERE node=tunnel_nodes.id AND untilMs IS NULL) ORDER BY slot')){
      allocate(row.id,row.owner,row.slot);
    }
  });
  const tickets=new Map(),active=new Map(),flows=new Map();
  // All accounts share one thread. When it is busy, an account that already had its part waits, and at least 60 ms stay free for the rest.
  const load={at:0,total:0,owners:new Map()};
  let checked=null; // permissions during one read, when nothing else can change them
  function late(owner){
    const now=performance.now(),end=load.at+load.total+60;
    if(now>=end){load.at=now;load.total=0;load.owners.clear();return 0;}
    return load.total>40&&(load.owners.get(owner)||0)>5?Math.ceil(end-now):0;
  }
  function timed(owner,read){
    const from=performance.now();
    checked=new Map();
    try{traffic.relayRead(read)}
    finally{
      checked=null;
      const n=performance.now()-from;
      load.total+=n;load.owners.set(owner,(load.owners.get(owner)||0)+n);
    }
  }
  let stopped=false;
  // As its own account sees it. "siteIp" is the relay number, which never depends on an account.
  const place=(viewer,d)=>{
    const n=views.number(viewer,d.id,d.slot);
    return {ip:ipText(n),...(d.meshIPv6?{ipv6:ipv6(n)}:{})};
  };
  const nodeRow=(d)=>({id:d.id,ownerId:d.owner,name:d.name,...place(d.owner,d),siteIp:ipText(d.slot),os:d.os,version:d.clientVersion||'',
    tunnel:true,online:active.has(d.slot),e2ee:!!active.get(d.slot)?.publicKey,lastSeen:d.seen?iso(d.seen):null});
  // As another account sees it.
  function seenBy(viewer,d){
    if(!d.tunnel||viewer===d.ownerId)return d;
    return {...d,...place(viewer,{id:d.id,slot:addressNumber(d.siteIp),meshIPv6:!!d.ipv6})};
  }
  function list(){return all(assigned+'ORDER BY n.slot').map(nodeRow)}
  function permitted(p){
    if(!checked)return lookup(p);
    if(!checked.has(p))checked.set(p,lookup(p));
    return checked.get(p);
  }
  function lookup(p){
    // Recheck both session and policy, including manual/pending/administrator holds.
    if(admin.keyAllowed?.(p.owner,p.id,p.session)===false||admin.policyAllowed?.(p.owner,p.id)===false)return false;
    return !!one('SELECT 1 FROM sessions s JOIN site_accounts a ON s.owner=a.owner '+
      'JOIN inventory i ON i.owner=s.owner AND i.device=? JOIN tunnel_nodes n ON n.owner=s.owner AND n.id=i.device '+
      'JOIN tunnel_addresses addr ON addr.node=n.id AND addr.address=? AND addr.untilMs IS NULL '+
      'LEFT JOIN site_device_holds h ON h.owner=s.owner AND h.device=i.device '+
      'LEFT JOIN peer_limits l ON l.owner=s.owner WHERE s.digest=? AND s.owner=? AND s.untilMs>? AND a.disabled=0 '+
      'AND i.blocked=0 AND i.pending=0 AND h.device IS NULL AND COALESCE(l.relayPaused,0)=0',
      p.id,p.slot,p.session,p.owner,clock());
  }
  const secure=createSecure({active,permitted,sharedGrant,access,parseAccess,traffic,clock,exitUdpPort,views,sharedOwners:(p,now)=>
    all("SELECT DISTINCT CASE WHEN s.owner=? THEN s.receiver ELSE s.owner END AS other "+
      "FROM shares s JOIN share_options o ON o.shareId=s.id WHERE s.state='accepted' AND o.tunnel=1 "+
      "AND (s.receiver=? OR (s.owner=? AND s.deviceId=?)) AND (o.accessUntil IS NULL OR o.accessUntil>?)",
      p.owner,p.owner,p.owner,p.id,now).map(r=>r.other)});
  const direct=rendezvous({clock,report:traffic.reportMesh,restricted:access.restricted,related:secure.related,sharedOwners(p,now){
    if(admin.canShare?.(p.owner,p.id)===false)return [];
    return all("SELECT DISTINCT CASE WHEN s.owner=? THEN s.receiver ELSE s.owner END AS other "+
      "FROM shares s JOIN share_options o ON o.shareId=s.id WHERE s.state='accepted' "+
      "AND NOT EXISTS(SELECT 1 FROM share_pauses WHERE shareId=s.id) "+
      "AND (s.receiver=? OR (s.owner=? AND s.deviceId=?)) AND o.tunnel=1 AND o.rateKiB=0 "+
      "AND o.quotaMiB=0 AND (o.accessUntil IS NULL OR o.accessUntil>?) LIMIT 128",
      p.owner,p.owner,p.owner,p.id,now).map(r=>r.other);
  },sharedPolicy(a,b,now){
    // A direct channel carries exactly one directional grant. Ambiguous
    // reciprocal grants and metered traffic stay on the enforcing relay.
    const ab=sharedGrant(a,b,now),ba=sharedGrant(b,a,now);
    if(!!ab===!!ba)return;
    const g=ab||ba;
    if(g.rateKiB||g.quotaMiB||!g.access||g.access==='none'&&!g.exitNode)return;
    if(g.access!=='none'&&g.access!=='all'){
      try{parseAccess(g.access)}catch{return}
    }
    return {key:g.id+'/'+g.version,server:ab?a:b,access:g.access,exit:g.exitNode===1,until:g.accessUntil??Infinity};
  },eligible(p){
    if(active.get(p.slot)!==p||!permitted(p))return false;
    // Direct transfers cannot enforce a server-side bandwidth cap. Retain
    // metered relay service for accounts with a configured direct rate.
    const policy=one('SELECT directPaused,directKiB,upKiB,downKiB,quotaMiB FROM peer_limits WHERE owner=?',p.owner);
    return !policy?.directPaused&&!policy?.directKiB&&!policy?.upKiB&&!policy?.downKiB&&!policy?.quotaMiB;
  }});
  function cleanup(){
    traffic.flushTunnels();
    for(const [key,p] of tickets)if(p.until<=clock())tickets.delete(key);
    for(const flow of flows.values())if(flow.until<=clock())forget(flow);
    // Relay transfers can exhaust the shared allowance while VPNs are idle.
    const quota=new Map();
    for(const p of active.values()){
      if(!quota.has(p.owner))quota.set(p.owner,traffic.hasTunnelQuota(p.owner));
      if(!quota.get(p.owner)||!permitted(p))drop(p);
    }
    refresh();
  }
  function refresh(){
    direct.sweep();
    secure.sweep();
  }
  const timer=setInterval(()=>{try{cleanup()}catch{for(const p of active.values())drop(p)}},2500);
  timer.unref();
  function ticket(owner,session,b){
    const {installation,name,os}=b;
    check(!stopped,503,'组网服务正在停止。');
    check(typeof installation==='string'&&/^[a-f0-9]{64}$/.test(installation),400,'请检查本机安装标识。');
    check(text(name,60)&&name.trim(),400,'请检查设备名称。');
    check(platforms.includes(os),400,'暂不支持该设备系统。');
    // The private part never leaves the device. A client without a key cannot reach one with a key.
    check(b.publicKey===undefined||validKey(b.publicKey),400,'设备公钥无效。');
    cleanup();
    check(tickets.size<2048&&active.size<1024,503,'当前组网服务繁忙。');
    // The second half of the places is for accounts with few devices online.
    check(active.size<512||[...active.values()].filter(p=>p.owner===owner).length<8,503,'当前组网服务繁忙。');
    const policy=traffic.allowed(owner,'relay');
    check(traffic.hasTunnelQuota(owner,policy),429,'本月中继剩余额度不足，请联系管理员。');
    const identity=hash(owner+':'+installation);
    check(!one('SELECT 1 FROM tunnel_revocations WHERE owner=? AND identity=?',owner,identity),
      403,'此设备身份已撤销，请重新注册设备。');
    let node=one(assigned+'WHERE n.owner=? AND n.identity=?',owner,identity);
    if(!node){
      check(one('SELECT COUNT(*) n FROM tunnel_nodes WHERE owner=?',owner).n<64,409,'当前账号已有 64 台组网设备。');
      // Removed devices keep their address for a day.
      check(one('SELECT COUNT(*) n FROM tunnel_addresses WHERE owner=? AND (untilMs IS NULL OR untilMs>?)',owner,clock()).n<192,
        429,'暂时无法分配更多地址，请稍后再试。');
      node=admin.transaction(()=>{
        const id=uid();
        const {lastInsertRowid:slot}=run('INSERT INTO tunnel_nodes(id,owner,identity,name,os,seen) VALUES(?,?,?,?,?,0)',id,owner,identity,name.trim(),os);
        run('DELETE FROM tunnel_addresses WHERE untilMs<=?',clock());
        allocate(id,owner,slot);
        const row=one(assigned+'WHERE n.id=?',id);
        admin.decorate([nodeRow(row)]);
        enrolled?.(owner,id,session);
        return row;
      });
    }
    check(node.slot<echoSlot,503,'组网地址不可用。');
    admin.checkDeviceKey?.(node,session);
    check(b.publicKey||!views.custom(owner,node.id),409,'此设备使用自定义组网地址，请先更新到 2.0.0 或更高版本。');
    // Display metadata only. Don't let a missing or malformed report prevent a VPN connection.
    const clientVersion=typeof b.clientVersion==='string'&&b.clientVersion.length<=32&&
      /^\d{1,6}\.\d{1,6}\.\d{1,6}(?:-r[1-9]\d{0,5})?$/.test(b.clientVersion)?b.clientVersion:'';
    // Only a client that protects its traffic can translate addresses.
    const address=b.publicKey?views.number(owner,node.id,node.slot):node.slot;
    const p={slot:node.slot,address,owner,id:node.id,session,clientVersion,meshIPv6:b.meshIPv6===true,publicKey:b.publicKey,until:clock()+30000};
    check(permitted(p),403,'暂不能接入。请核对设备审批、暂停状态和同账号互访设置。');
    for(const [k,v] of tickets)if(v.slot===p.slot)tickets.delete(k);
    const token=randomBytes(32).toString('hex');
    tickets.set(hash(token),p);
    return {ok:true,token,ip:ipText(p.address),...(p.meshIPv6?{ipv6:ipv6(p.address)}:{}),id:p.id,mtu};
  }
  function drop(p){
    if(active.get(p.slot)!==p)return;
    active.delete(p.slot);
    direct.remove(p);
    secure.leave(p);
    for(const key of p.flows)forget(flows.get(key));
    try{
      run('UPDATE tunnel_nodes SET seen=? WHERE id=?',clock(),p.id);
      admin.deviceEvent?.(p.owner,p.id,'offline',ipText(p.address));
    }catch{}
    p.wire.close();
  }
  function disconnectNode(owner,id){
    for(const [key,p] of tickets)if(p.owner===owner&&p.id===id)tickets.delete(key);
    for(const p of active.values())if(p.owner===owner&&p.id===id)drop(p);
  }
  function connectionId(owner,id,session){
    for(const p of active.values()){
      if(p.owner===owner&&p.id===id&&(session===undefined||session===p.session)&&permitted(p))return p.connectionId;
    }
    return null;
  }
  function activeExitCount(owner,id){
    // The content of a protected tunnel does not show whether it is an exit.
    if(Array.from(active.values()).some(p=>p.owner===owner&&p.id===id&&p.publicKey))return null;
    let count=0;
    const now=clock();
    for(const flow of flows.values()){
      if(flow.server.owner!==owner||flow.server.id!==id||!flow.ready||flow.until<=now)continue;
      const grant=sharedGrant(flow.server,flow.client,now);
      if(grant?.exitNode&&grant.id===flow.id&&grant.version===flow.version&&permitted(flow.server)&&permitted(flow.client))count++;
    }
    return count;
  }
  // A stale packet for the old IP must not immediately reach another node.
  // The original device can still switch back during this quarantine.
  function retire(owner,id){
    check(run('UPDATE tunnel_addresses SET untilMs=? WHERE owner=? AND node=? AND untilMs IS NULL',
      clock()+86400000,owner,id).changes===1,409,'组网地址已变更，请刷新后重试。');
  }
  function changeIPv4(owner,id,body){
    const slot=addressNumber(body?.ip),expected=addressNumber(body?.expected);
    check(slot&&expected&&Object.keys(body).every(k=>['ip','expected','confirmIPv6'].includes(k))&&
      (body.confirmIPv6===undefined||typeof body.confirmIPv6==='boolean'),400,'请填写有效的组网 IPv4 地址。');
    const current=one(assigned+'WHERE n.id=?',id);
    // The address inside an older client is the relay number. The route checked the share.
    const keyed=current&&(active.get(current.slot)?.publicKey||Number(current.clientVersion.split('.')[1])>=10);
    check(current,404,'未找到可操作的设备。');
    check(current.owner===owner||keyed,409,'请先把此设备更新到 2.0.0 或更高版本。');
    if(keyed)return changeView(owner,current,slot,expected,body);
    const result=admin.transaction(()=>{
      const node=one(assigned+'WHERE n.owner=? AND n.id=?',owner,id);
      check(!one('SELECT 1 FROM site_device_holds WHERE owner=? AND device=?',owner,id),403,'设备已由管理员暂停，请联系管理员。');
      check(node.slot===expected,409,'组网地址已变更，请刷新后重试。');
      const response={ok:true,ip:body.ip,...(node.meshIPv6?{ipv6:ipv6(slot)}:{})};
      if(slot===expected)return response;
      check(!node.meshIPv6||body.confirmIPv6===true,409,'请先确认同时修改组网 IPv6 地址。');
      run('DELETE FROM tunnel_addresses WHERE untilMs<=?',clock());
      const prior=one('SELECT node,owner FROM tunnel_addresses WHERE address=?',slot);
      check((!prior||prior.owner===owner&&prior.node===id)&&!views.holder(owner,slot),409,'该地址已被占用或暂时保留。');
      // Bound reservations per account so rapid edits cannot consume the pool.
      check(prior||one('SELECT count(*) n FROM tunnel_addresses WHERE owner=? AND untilMs IS NOT NULL',owner).n<64,
        429,'暂时无法分配更多地址，请稍后再试。');
      retire(owner,id);
      if(prior)run('UPDATE tunnel_addresses SET untilMs=NULL WHERE address=?',slot);
      else run('INSERT INTO tunnel_addresses(address,node,owner) VALUES(?,?,?)',slot,id,owner);
      const detail=body.expected+' → '+body.ip;
      admin.deviceEvent(owner,id,'ipv4',detail);
      admin.log(owner,'修改设备 IPv4',node.name+' · '+detail);
      return response;
    });
    if(slot!==expected)disconnectNode(owner,id);
    return result;
  }
  // Only this account sees the new address. The relay and everyone else keep theirs.
  function changeView(viewer,node,slot,expected,body){
    const response={ok:true,ip:body.ip,...(node.meshIPv6?{ipv6:ipv6(slot)}:{})};
    admin.transaction(()=>{
      check(views.number(viewer,node.id,node.slot)===expected,409,'组网地址已变更，请刷新后重试。');
      if(slot===expected)return;
      check(!node.meshIPv6||body.confirmIPv6===true,409,'请先确认同时修改组网 IPv6 地址。');
      views.move(viewer,node.id,slot);
      const detail=body.expected+' → '+body.ip;
      if(viewer===node.owner)admin.deviceEvent(viewer,node.id,'ipv4',detail);
      admin.log(viewer,'修改设备 IPv4',(viewer===node.owner?node.name:views.alias(viewer,node.id)||node.name)+' · '+detail);
    });
    // The numbers are fixed for a connection. The clients of this account connect again.
    if(slot!==expected)for(const p of active.values()){
      if(p.owner===viewer&&(p.id===node.id||[...p.numbers.keys()].some(o=>o.id===node.id)))drop(p);
    }
    return response;
  }
  // Called inside management's removal transaction, before deleting the node.
  // An ephemeral installation may register again.
  function revokeNode(owner,id,final=true){
    check(db.isTransaction,409,'登记已不存在。');
    views.forget(id);
    if(final)check(run('INSERT INTO tunnel_revocations(owner,identity) SELECT owner,identity FROM tunnel_nodes WHERE owner=? AND id=?',
      owner,id).changes===1,404,'登记已不存在。');
    retire(owner,id);
    disconnectNode(owner,id);
  }
  function forget(flow){
    flow.client.flows.delete(flow.key);
    flow.server.flows.delete(flow.key);
    flows.delete(flow.key);
  }
  function sharedGrant(server,client,now){
    if(admin.canShare?.(server.owner,server.id)===false||admin.canShare?.(client.owner,client.id)===false)return;
    return one("SELECT s.id,s.access,o.version,o.rateKiB,o.quotaMiB,o.usedBytes,o.exitNode,o.accessUntil FROM shares s "+
      "JOIN share_options o ON o.shareId=s.id WHERE s.owner=? AND s.deviceId=? AND s.receiver=? "+
      "AND NOT EXISTS(SELECT 1 FROM share_pauses WHERE shareId=s.id) "+
      "AND s.state='accepted' AND o.tunnel=1 AND (o.accessUntil IS NULL OR o.accessUntil>?)",
      server.owner,server.id,client.owner,now);
  }
  function forwardExit(p,target,frame){
    const kind=exitKind(frame);
    if(!kind)return;
    const request=kind===FIND||kind===HELLO||kind===UP;
    const client=request?p:target,server=request?target:p;
    const now=clock(),grant=sharedGrant(server,client,now);
    const key=(kind<=OFFER?'find/':'exit/')+client.slot+'/'+server.slot;
    let flow=flows.get(key);
    if(flow&&(flow.until<=now||!grant?.exitNode||flow.id!==grant.id||flow.version!==grant.version)){
      forget(flow);
      flow=null;
    }
    if(!grant?.exitNode)return;
    const nonce=frame.subarray(32,48);
    if(kind!==FIND&&kind!==HELLO&&(!flow||!flow.nonce.equals(nonce)))return;
    if(kind>=UP&&(!flow.ready||!validExitData(frame.subarray(48),client.slot,kind===UP)))return;
    if(kind===READY&&!flow.greeting)return;
    if(!flow&&(flows.size>=16384||client.flows.size>=512||server.flows.size>=2048))return;
    if(!traffic.sharedTunnel(p.owner,target.owner,grant,frame.length,()=>target.wire.send(frame)))return;
    if(kind===OFFER){forget(flow);return;}
    if(kind===FIND||kind===HELLO){
      const renewed=flow?.nonce.equals(nonce)&&flow.ready;
      const until=renewed?flow.until:now+6000;
      if(!flow){client.flows.add(key);server.flows.add(key);}
      flows.set(key,{key,client,server,id:grant.id,version:grant.version,nonce:Buffer.from(nonce),
        greeting:kind===HELLO,ready:!!renewed,until});
    }else if(kind===READY){
      flow.greeting=false;
      flow.ready=true;
      flow.until=now+12000;
    }
  }
  function forwardShared(p,target,frame){
    const v6=frame[0]>>4===6,offset=v6?40:20;
    const proto=frame[v6?6:9],src=frame.readUInt16BE(offset),dst=frame.readUInt16BE(offset+2);
    if((proto!==6&&proto!==17)||!src||!dst)return;
    // Neither a service ACL nor a generic UDP reply window can authorize ExitWire.
    if(proto===17&&(src===exitUdpPort||dst===exitUdpPort)){
      if(!v6&&src===dst)forwardExit(p,target,frame);
      return;
    }
    const prefix=(v6?'v6/':'v4/')+proto+'/';
    const now=clock(),key=prefix+p.slot+':'+src+'/'+target.slot+':'+dst;
    const reverse=prefix+target.slot+':'+dst+'/'+p.slot+':'+src;
    let flow=flows.get(key)||flows.get(reverse);
    if(flow&&flow.until<=now){forget(flow);flow=null;}
    const reply=flow?.key===reverse;
    const client=reply?target:p,server=reply?p:target,port=reply?src:dst;
    // The flow tracks replies, never authority. Re-read the grant on every
    // packet, including replies, and invalidate it on any change of version.
    const grant=sharedGrant(server,client,now);
    if(flow&&(!grant||flow.id!==grant.id||flow.version!==grant.version)){
      forget(flow);flow=null;
      if(reply)return;
    }
    if(!grant||grant.access==='none')return;
    // 'all' skips only the destination-port list. Protocol, ExitWire, peer
    // identity, flow direction, accounting and grant expiry still apply.
    if(grant.access!=='all'&&!parseAccess(grant.access).some(rule=>rule.proto===(proto===6?'tcp':'udp')&&rule.ports.includes(port)))return;
    if(!flow&&(flows.size>=16384||client.flows.size>=512||server.flows.size>=2048))return;
    // A UDP reply cannot hold its own window open indefinitely.
    const state=proto===6?tcpState(frame,flow,reply,now,offset):{until:reply?flow.until:now+30000};
    if(!state||!traffic.sharedTunnel(p.owner,target.owner,grant,frame.length,()=>target.wire.send(frame)))return;
    if(state.closed)return forget(flow);
    if(!flow){client.flows.add(key);server.flows.add(key);}
    const flowKey=reply?reverse:key;
    flows.set(flowKey,{key:flowKey,client,server,id:grant.id,version:grant.version,...state});
  }
  // With mutual access off, a rule opens one direction. Answers pass only for a connection that it allows.
  function ownAllowed(p,target,frame){
    const v6=frame[0]>>4===6,offset=v6?40:20,proto=frame[v6?6:9];
    const allows=(client,server,kind,port)=>access.allows(p.owner,client.id,server.id,kind,port);
    if(proto!==6&&proto!==17){
      const request=frame[offset]===(v6?128:8);
      return request?allows(p,target,'ping'):allows(target,p,'ping');
    }
    const src=frame.readUInt16BE(offset),dst=frame.readUInt16BE(offset+2);
    if(!src||!dst)return false;
    if(proto===17&&(src===exitUdpPort||dst===exitUdpPort)){
      // Someone's internet traffic. Only a rule for everything includes it.
      const kind=!v6&&src===dst?exitKind(frame):0;
      if(!kind)return false;
      return kind===FIND||kind===HELLO||kind===UP?allows(p,target,'all'):allows(target,p,'all');
    }
    const name=proto===6?'tcp':'udp',prefix='own/'+(v6?'v6/':'v4/')+proto+'/';
    const now=clock(),key=prefix+p.slot+':'+src+'/'+target.slot+':'+dst;
    const reverse=prefix+target.slot+':'+dst+'/'+p.slot+':'+src;
    let flow=flows.get(key)||flows.get(reverse);
    if(flow&&flow.until<=now){forget(flow);flow=null;}
    const reply=flow?.key===reverse;
    const client=reply?target:p,server=reply?p:target;
    if(!allows(client,server,name,reply?src:dst)){
      if(flow)forget(flow);
      return false;
    }
    if(!flow&&(flows.size>=16384||client.flows.size>=512||server.flows.size>=2048))return false;
    const state=proto===6?tcpState(frame,flow,reply,now,offset):{until:reply?flow.until:now+30000};
    if(!state)return false;
    if(state.closed)forget(flow);
    else{
      if(!flow){client.flows.add(key);server.flows.add(key);}
      const flowKey=reply?reverse:key;
      flows.set(flowKey,{key:flowKey,client,server,...state});
    }
    return true;
  }
  function forward(p,frame){
    if(active.get(p.slot)!==p)return;
    if(direct.control(p,frame)||secure.forward(p,frame,drop))return;
    const dst=destination(frame,p.address);
    if(dst===echoSlot){
      const reply=echoReply(frame);
      if(!reply)return;
      if(!permitted(p)){drop(p);return;}
      if(traffic.tunnel(p.owner,frame.length))p.wire.send(reply);
      return;
    }
    const target=active.get(dst);
    // Nothing unprotected goes to or comes from a device that has a key.
    if(!target||p.publicKey||target.publicKey)return;
    if((frame[0]>>>4===6||frame.length>mtu||frame.length>48&&exitKind(frame)&&frame[48]>>>4===6)&&
        (!p.meshIPv6||!target.meshIPv6))return;
    if(!permitted(p)){drop(p);return;}
    if(!permitted(target)){drop(target);return;}
    if(target.owner!==p.owner)return forwardShared(p,target,frame);
    if(access.restricted(p.owner)&&!ownAllowed(p,target,frame))return;
    if(!traffic.tunnel(p.owner,frame.length))return;
    // A full write buffer only drops this packet. The wire handles dead peers.
    target.wire.send(frame);
  }
  function upgrade(req,socket,head){
    const deny=()=>socket.destroy();
    socket.on('error',()=>socket.destroy());
    const h=req.headers;
    const match=/^Bearer ([0-9a-f]{64})$/.exec(h.authorization||'');
    if(stopped||req.method!=='GET'||req.url!=='/api/tunnel/socket'||!hosts.includes(h.host)||h.origin!==undefined||
       h.cookie!==undefined||!match)return deny();
    const key=hash(match[1]),p=tickets.get(key);
    tickets.delete(key);
    try{
      if(!p||p.until<=clock()||!permitted(p)||active.size>=1024||!traffic.hasTunnelQuota(p.owner))return deny();
      p.wire=upgradeWire(req,socket,head,{
        pace:()=>late(p.owner),
        onRead:read=>timed(p.owner,read),
        onBinary:frame=>{try{forward(p,frame)}catch{drop(p)}},
        onClose:()=>drop(p)
      });
      if(!p.wire)return;
      const old=active.get(p.slot);
      if(old)drop(old);
      p.flows=new Set();
      p.granted=new Map(); // number here -> peer and what this device knows about it
      p.numbers=new Map(); // peer -> number here
      p.connectionId=uid();
      active.set(p.slot,p);
      if(!p.wire.send(Buffer.from(JSON.stringify({v:1,id:p.id,ip:ipText(p.address),mtu}))))return drop(p);
      // Only the ticket that reached the authenticated tunnel may change the displayed version.
      run('UPDATE tunnel_nodes SET seen=?,clientVersion=?,meshIPv6=? WHERE id=?',clock(),p.clientVersion,+p.meshIPv6,p.id);
      if(p.publicKey)run('INSERT INTO tunnel_keys VALUES(?,?) ON CONFLICT(node) DO UPDATE SET key=excluded.key',p.id,p.publicKey);
      admin.deviceEvent?.(p.owner,p.id,'online',ipText(p.address));
      secure.join(p);
    }catch{if(p)drop(p);deny()}
  }
  function close(){
    if(stopped)return;
    stopped=true;clearInterval(timer);tickets.clear();
    for(const p of active.values())drop(p);
    direct.close();
    traffic.flushTunnels();
  }
  // Id, name, address and last known public key of the devices of an account, and of connected ones shared with it.
  function keys(owner){
    const saved=new Map(all('SELECT k.node,k.key FROM tunnel_keys k JOIN tunnel_nodes n ON n.id=k.node WHERE n.owner=?',owner).map(r=>[r.node,r.key]));
    const own=all(assigned+'WHERE n.owner=? ORDER BY n.slot',owner).filter(d=>saved.has(d.id))
      .map(d=>({id:d.id,name:one('SELECT alias FROM inventory WHERE owner=? AND device=?',owner,d.id)?.alias||d.name,ip:place(owner,d).ip,key:saved.get(d.id)}));
    const others=new Map();
    for(const p of active.values())if(p.owner===owner)for(const o of p.numbers.keys())
      if(o.owner!==owner&&o.publicKey)others.set(o.id,{id:o.id,name:views.alias(owner,o.id)||one('SELECT name FROM tunnel_nodes WHERE id=?',o.id)?.name||'',
        ip:ipText(views.number(owner,o.id,o.slot)),key:o.publicKey,shared:true});
    return [...own,...others.values()];
  }
  function onlinePeers(viewer){
    return Array.from(active.values()).filter(p=>permitted(p)&&traffic.hasTunnelQuota(p.owner))
      .map(p=>({ownerId:p.owner,id:p.id,ip:ipText(views.number(viewer??p.owner,p.id,p.slot))}));
  }
  return {list,seenBy,ticket,platforms,upgrade,close,onlinePeers,keys,changeIPv4,revokeNode,disconnectNode,connectionId,activeExitCount,
    refreshDirect:refresh,listenDirect:direct.listen,get directPort(){return direct.port},get directIpv6(){return direct.ipv6}};
}
