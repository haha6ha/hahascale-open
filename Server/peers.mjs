import {randomBytes} from 'node:crypto';

// Pair two sessions of one account. No device or network grants.
export function peerRooms({clock,requireThat,text,alive,stun,traffic}) {
  const rooms=new Map();
  const servers=stun && /^stun:[a-z0-9.-]+(:[0-9]{1,5})?$/i.test(stun)?[{urls:stun}]:[];
  const expired=r=>r.until<=clock() || r.ends.some(e=>!alive(e.session,r.owner));
  const fileLimit=1048576, totalLimit=32*fileLimit;
  function fileBytes(end,name,data,sealed){
    requireThat(!end.file,400,'请等待对端保存或拒绝上一个文件。');
    requireThat(sealed?protectedText(name,maxName):text(name,100)&&name.length&&name===name.trim()&&!/[\\/:*?"<>|]|\p{Cs}|^\.|\.$/u.test(name)
      && !/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i.test(name),400,'文件名无效，请重命名。');
    requireThat(typeof data==='string'&&data.length>0&&data.length<=4*Math.ceil((fileLimit+(sealed?overhead:0))/3),413,'文件应在 1 字节至 1 MiB 之间。');
    const bytes=Buffer.from(data,'base64');
    requireThat(bytes.length<=fileLimit+(sealed?overhead:0)&&(!sealed||bytes.length>overhead)&&bytes.toString('base64')===data,400,'文件编码或长度有误。');
    let total=bytes.length;
    for(const r of rooms.values())for(const e of r.ends)total+=e.file?.bytes.length||0;
    requireThat(total<=totalLimit,503,'中继暂存空间不足，稍后重试。');
    return bytes;
  }
  // Devices from 2.0 encrypt everything with a code that only they know. The
  // controller checks the size, and the receiving device checks the content.
  const protectedText=(v,limit)=>typeof v==='string'&&v.length>=44&&v.length<=limit&&v.length%4===0&&/^[A-Za-z0-9+/]+={0,2}$/.test(v);
  const maxText=2784,maxName=584,maxPath=9600,overhead=32;
  function sweep(){
    for(const [key,r] of rooms) if(expired(r)) rooms.delete(key);
  }
  const timer=setInterval(sweep,15000);
  timer.unref();
  function exchange(owner,session,b,paid){
    const {action,mode,code,key,sdp,message,ack}=b,sealed=b.sealed===true;
    const end=()=>({session,key:randomBytes(24).toString('hex'),queue:[],seq:0});
    if(action==='create'){
      traffic.allowed(owner,mode);
      requireThat(['direct','relay','tcp','udp'].includes(mode),400,'请选择有效的配对方式。');
      if(mode==='tcp'||mode==='udp'){
        requireThat(Number.isInteger(b.port)&&b.port>=1024&&b.port<=65535,400,'请指定本机服务端口。');
      }
      requireThat(rooms.size<512 && [...rooms.values()].filter(r=>r.owner===owner).length<4,429,'配对数量已达上限。');
      // The room of a protected pairing is named by a hash of the code.
      requireThat(sealed?/^[0-9a-f]{12}$/.test(code):code===undefined,400,'配对码无效。');
      requireThat(!sealed||!rooms.has(code),409,'请重新生成配对码。');
      const id=sealed?code:randomBytes(6).toString('hex'),host=end();
      rooms.set(id,{owner,mode,sealed,port:mode==='tcp'||mode==='udp'?b.port:null,ends:[host],until:clock()+120000});
      return {code:id,key:host.key,servers};
    }
    const r=rooms.get(code);
    requireThat(r&&r.owner===owner&&!expired(r),404,'配对已结束或配对码无效。');
    const policy=action==='close'?null:traffic.allowed(owner,r.mode);
    if(action==='join'){
      requireThat(r.sealed===sealed,400,'两台设备都需要更新到 2.0.0 或更高版本。');
      requireThat(r.ends.length===1&&r.mode===mode,400,'请检查连接方式或重新配对。');
      requireThat(r.port===null||b.port===r.port,400,'端口与提供端不符。');
      const guest=end();
      r.ends.push(guest);
      r.until=clock()+600000;
      return {code,key:guest.key,servers};
    }
    const i=r.ends.findIndex(e=>e.session===session&&e.key===key);
    requireThat(i>=0,403,'配对身份无效。');
    const me=r.ends[i],other=r.ends[1-i];
    if(r.mode!=='relay'&&other&&['poll','close'].includes(action)&&b.sentBytes!==undefined){
      requireThat(Number.isSafeInteger(b.sentBytes)&&b.sentBytes>=0&&b.sentBytes<=2**40,400,'直连上报数据无效。');
      if(b.sentBytes>(me.sent||0)){
        traffic.report(owner,r.mode,b.sentBytes-(me.sent||0));
        me.sent=b.sentBytes;
      }
    }
    if(action==='close'){rooms.delete(code);return {ok:true}}
    const pace=(field,n)=>{
      const delay=traffic.charge(owner,field,n,paid?.n===n?paid.revision:undefined);
      return delay?.then(revision=>exchange(owner,session,b,{revision,n}));
    };
    if(action==='signal'){
      requireThat(r.mode!=='relay'&&!me.sdp&&(r.sealed?protectedText(sdp,maxPath):typeof sdp==='string'&&sdp.startsWith('v=0')&&sdp.length<=7000),400,'连接信息无效。');
      me.sdp=sdp;
    }else if(action==='send'){
      requireThat(r.mode==='relay'&&other&&(r.sealed?protectedText(message,maxText):text(message,512)&&message.trim()),400,'中继消息无效。');
      requireThat(other.queue.length<16,429,'请等待对端接收。');
      const wait=pace('textUp',Buffer.byteLength(message));if(wait)return wait;
      other.queue.push({id:++other.seq,message});
    }else if(action==='upload'){
      requireThat(r.mode==='relay'&&other,400,'请先完成中继配对。');
      const bytes=fileBytes(other,b.name,b.data,r.sealed);
      const wait=pace('fileUp',bytes.length);if(wait)return wait;
      other.file={meta:{id:randomBytes(12).toString('hex'),name:b.name,size:bytes.length},bytes};
    }else if(action==='download'||action==='discard'){
      requireThat(me.file&&me.file.meta.id===b.id,404,'未找到待接收文件。');
      if(action==='download'){
        const wait=pace('fileDown',me.file.bytes.length);if(wait)return wait;
        return {...me.file.meta,data:me.file.bytes.toString('base64')};
      }
      delete me.file;
    }else if(action==='poll'){
      requireThat(r.mode==='relay'||!policy.directKiB||b.sentBytes!==undefined,403,'账号已开启直连限速，请更新客户端。');
      requireThat(Number.isSafeInteger(ack)&&ack>=0&&ack<=me.seq,400,'接收序号无效。');
      const messages=me.queue.filter(m=>m.id>ack);
      const wait=pace('textDown',messages.reduce((n,m)=>n+Buffer.byteLength(m.message),0));if(wait)return wait;
      me.queue=messages;
      const streams=policy.directKiB?[...rooms.values()].filter(x=>x.owner===owner&&x.mode!=='relay'&&x.ends.length===2).length:0;
      return {joined:!!other,sdp:other?.sdp,messages,file:me.file?.meta||null,
        directBps:streams?Math.floor(policy.directKiB*1024/(2*streams)):0};
    }else requireThat(false,400,'未知配对操作。');
    return {ok:true};
  }
  return {exchange,close(){clearInterval(timer);rooms.clear()}};
}
