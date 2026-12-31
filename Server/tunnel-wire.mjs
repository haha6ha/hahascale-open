import {createHash,randomBytes} from 'node:crypto';
import {isUtf8} from 'node:buffer';

// RFC 6455 transport for one bounded binary packet per message. The HTTP
// upgrade handler must authenticate the caller and check the path first.
const MAX=2048, MAX_QUEUE=128*1024;
const GUID='258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const PING_INTERVAL=12000, PONG_TIMEOUT=30000;

function frame(opcode,payload){
  const n=payload.length,header=n<126?2:4;
  const out=Buffer.allocUnsafe(header+n);
  out[0]=0x80|opcode;
  out[1]=n<126?n:126;
  if(header===4)out.writeUInt16BE(n,2);
  out.set(payload,header);
  return out;
}

function finish(socket,bytes){
  if(socket.destroyed)return;
  if(!socket.writable){ socket.destroy(); return; }
  // Upgraded sockets have no remaining HTTP timeouts. Bound a half-close
  // even if the other end stops reading or never responds to our FIN.
  const timeout=setTimeout(()=>socket.destroy(),1000);
  timeout.unref();
  socket.once('close',()=>clearTimeout(timeout));
  try { socket.end(bytes); } catch { socket.destroy(); }
}

function reject(socket,status){
  socket.on('error',()=>socket.destroy());
  finish(socket,'HTTP/1.1 '+status+'\r\nSec-WebSocket-Version: 13\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
  return null;
}

export function upgradeWire(req,socket,head,{onBinary,onClose,onRead,pace}){
  const h=req.headers,key=h['sec-websocket-key'];
  if(socket.destroyed || !socket.writable)return null;
  if(req.method!=='GET' || req.httpVersion!=='1.1' || !h.host ||
     h.upgrade?.toLowerCase()!=='websocket' ||
     !h.connection?.split(',').some(s=>s.trim().toLowerCase()==='upgrade') ||
     h['transfer-encoding']!==undefined ||
     h['content-length']!==undefined && h['content-length']!=='0' ||
     typeof key!=='string' || !/^[a-zA-Z0-9+/]{22}==$/.test(key) ||
     Buffer.from(key,'base64').toString('base64')!==key){
    return reject(socket,'400 Bad Request');
  }
  if(h['sec-websocket-version']!=='13')return reject(socket,'426 Upgrade Required');
  const accept=createHash('sha1').update(key+GUID,'ascii').digest('base64');
  const response='HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n';

  // A complete frame never needs more than two length octets and a mask.
  // Keep partial reads bounded even when each byte arrives separately.
  const scratch=Buffer.allocUnsafe(MAX+8);
  let used=0,fragment=null,joined=0,stopped=false,blocked=false,held=false;
  let heartbeat,deadline,challenge;

  function stop(bytes){
    if(stopped)return;
    stopped=true;
    clearInterval(heartbeat);
    clearTimeout(deadline);
    fragment=challenge=null;
    socket.off('data',read);
    socket.off('drain',drain);
    socket.off('end',lost);
    if(bytes)finish(socket,bytes);
    else if(!socket.destroyed)socket.destroy();
    try { onClose(); } catch { /* The transport is already closed. */ }
  }
  function lost(){stop();}
  function close(code=1000){
    const data=Buffer.alloc(2);
    data.writeUInt16BE(code);
    stop(frame(8,data));
  }
  function drain(){blocked=false;}
  function write(bytes){
    if(stopped)return false;
    if(socket.destroyed || !socket.writable || socket.writableLength+bytes.length>MAX_QUEUE){
      lost();
      return false;
    }
    if(blocked)return false;
    try {
      // A false write result still means this packet was accepted. Drop new
      // datagrams until drain instead of maintaining an unbounded JS queue.
      if(!socket.write(bytes))blocked=true;
      return !stopped;
    }catch{lost();return false;}
  }
  function ping(){
    if(!challenge){
      challenge=randomBytes(8);
      deadline=setTimeout(lost,PONG_TIMEOUT);
      deadline.unref();
    }
    write(frame(9,challenge));
  }
  function receive(op,fin,data){
    if(op===8){
      if(data.length===1)return close(1002);
      if(data.length>=2){
        const code=data.readUInt16BE();
        if(!(code>=1000 && code<=1014 && ![1004,1005,1006].includes(code) ||
             code>=3000 && code<=4999))return close(1002);
        if(!isUtf8(data.subarray(2)))return close(1007);
      }
      return stop(frame(8,data));
    }
    if(op===9){write(frame(10,data));return;}
    if(op===10){
      if(challenge && data.equals(challenge)){
        clearTimeout(deadline);
        challenge=null;
      }
      return;
    }
    if(!fin || fragment){
      if(!fragment){fragment=Buffer.allocUnsafe(MAX);joined=0;}
      fragment.set(data,joined);joined+=data.length;
      if(!fin)return;
      data=fragment.subarray(0,joined);fragment=null;joined=0;
    }
    try { onBinary(Buffer.from(data)); } catch { close(1011); }
  }
  function read(chunk){
    // The sender waits. Nothing is lost.
    const late=pace?.();
    if(late){
      held=true;socket.pause();
      setTimeout(()=>{
        if(stopped)return;
        held=false;read(chunk);
        if(!stopped&&!held)socket.resume();
      },late).unref();
      return;
    }
    try{
      if(onRead)onRead(()=>parse(chunk));
      else parse(chunk);
    }catch{close(1011);}
  }
  function parse(chunk){
    let pos=0;
    while(!stopped && pos<chunk.length){
      const copy=Math.min(scratch.length-used,chunk.length-pos);
      chunk.copy(scratch,used,pos,pos+copy);
      used+=copy;pos+=copy;
      let start=0;
      while(!stopped && used-start>=2){
        const a=scratch[start],b=scratch[start+1],op=a&15,fin=!!(a&128);
        let n=b&127,p=start+2;
        if(a&112 || !(b&128) || ![0,1,2,8,9,10].includes(op) ||
           op>=8 && (!fin || n>125) || op===0 && !fragment ||
           (op===1 || op===2) && fragment)return close(1002);
        if(op===1)return close(1003);
        // Any valid 64-bit length is already larger than our packet limit.
        if(n===127)return close(1009);
        if(n===126){
          if(used-p<2)break;
          n=scratch.readUInt16BE(p);p+=2;
          if(n<126)return close(1002);
        }
        if(n>MAX || op===0 && joined+n>MAX)return close(1009);
        if(used-p<4+n)break;
        const data=scratch.subarray(p+4,p+4+n);
        for(let i=0;i<n;i++)data[i]^=scratch[p+(i&3)];
        start=p+4+n;
        receive(op,fin,data);
      }
      if(start){scratch.copyWithin(0,start,used);used-=start;}
    }
  }

  socket.pause();
  socket.on('error',lost);
  socket.once('close',lost);
  socket.once('end',lost);
  socket.on('drain',drain);
  socket.setTimeout(0);
  if(!write(response))return null;
  heartbeat=setInterval(ping,PING_INTERVAL);
  heartbeat.unref();
  // Wait for the caller to register its peer before delivering pipelined data.
  process.nextTick(()=>{
    if(stopped)return;
    if(head?.length)read(head);
    if(!stopped){socket.on('data',read);if(!held)socket.resume();}
  });
  return {
    send(buffer){
      return !stopped && !blocked && buffer instanceof Uint8Array && buffer.length<=MAX &&
        write(frame(2,buffer));
    },
    close(){close();}
  };
}
