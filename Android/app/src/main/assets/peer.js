// Local, credential-free WebRTC worker. Native code owns signaling, UI and file access.
var peerCommand = (function () {
  'use strict';
  var pc, dc, host, events=[], dead=false, offered=false, outgoing=null, incoming=null;
  var service='',label='text',streams={},nextId=0;
  var sentBytes=0,bps=0,waiting=[],cooling=false;
  function drain(){
    if(dead||cooling||!waiting.length)return;
    var item=waiting.shift();
    try {
      item.send();
      sentBytes+=item.size;
      if(bps&&item.size){
        cooling=true;
        setTimeout(function(){cooling=false;drain();},Math.ceil(item.size*1000/bps));
      } else drain();
    } catch(error){fail();}
  }
  function paced(size,send){
    requireState(waiting.length<32);
    waiting.push({size:size,send:send});
    drain();
  }
  function fail() {
    if (dead) return;
    dead=true; events=[{type:'failed'}];
    if (pc) pc.close();
  }
  function emit(e) {
    if (events.length>=64) fail();
    if (!dead) events.push(e);
  }
  function requireState(ok) { if (!ok) throw Error('Invalid transfer state'); }
  function binary(bytes) {
    var s='';
    for (var i=0;i<bytes.length;i++) s+=String.fromCharCode(bytes[i]);
    return btoa(s);
  }
  function sendFrame(code, bytes) {
    var frame=new Uint8Array(1+(bytes?bytes.length:0));
    frame[0]=code;
    if (bytes) frame.set(bytes,1);
    dc.send(frame.buffer);
  }
  function nextChunk() {
    if (dead || !outgoing || !outgoing.accepted) return;
    if (dc.bufferedAmount>131072) {setTimeout(nextChunk,80);return;}
    emit({type:'next',offset:outgoing.offset});
  }
  function received(data) {
    if (typeof data==='string') {
      requireState(data.length<=512);
      emit({type:'message',value:data});return;
    }
    requireState(data instanceof ArrayBuffer && data.byteLength>=1 && data.byteLength<=16385);
    var bytes=new Uint8Array(data),body=bytes.subarray(1);
    switch (bytes[0]) {
    case 1:
      if (incoming) {sendFrame(5);return;}
      requireState(body.length<=1024);
      var meta=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(body));
      requireState(typeof meta.name==='string' && meta.name.length>0 && meta.name.length<=100 &&
                   typeof meta.size==='number' && meta.size===Math.floor(meta.size) && meta.size>=1 && meta.size<=1048576);
      incoming={size:meta.size,offset:0};
      emit({type:'offer',name:meta.name,size:meta.size});break;
    case 2:
      requireState(incoming && incoming.bytes && !incoming.done && body.length && incoming.offset+body.length<=incoming.size);
      incoming.bytes.set(body,incoming.offset);
      incoming.offset+=body.length;break;
    case 3:
      requireState(!body.length && incoming && !incoming.done && incoming.offset===incoming.size);
      incoming.done=true; incoming.offset=0;
      emit({type:'ready'});break;
    case 4:
      requireState(!body.length && outgoing && !outgoing.accepted);
      outgoing.accepted=true;nextChunk();break;
    case 5:
      requireState(!body.length && outgoing && !outgoing.accepted);
      outgoing=null;emit({type:'declined'});break;
    default: fail();
    }
  }
  function packet(id,data) {
    if (id && data==='eof') {emit({type:'packet',id:id,data:''});return;}
    requireState(data instanceof ArrayBuffer && data.byteLength>0 && data.byteLength<=16384);
    emit({type:'packet',id:id,data:binary(new Uint8Array(data))});
  }
  function stream(c,id) {
    if (Object.keys(streams).length>=4 || streams[id] || c.label!=='stream' || c.ordered===false) {
      c.close();if (!host) emit({type:'drop',id:id});return;
    }
    streams[id]=c;c.binaryType='arraybuffer';
    var ready=false;
    c.onopen=function(){if (!ready) {ready=true;emit({type:'stream',id:id});}};
    c.onclose=c.onerror=function(){
      if (streams[id]===c) {delete streams[id];emit({type:'drop',id:id});}
    };
    c.onmessage=function(e){try {packet(id,e.data);} catch (error) {fail();}};
    if (c.readyState==='open') c.onopen();
  }
  function serviceCommand(b){
    var c=b.id?streams[b.id]:dc;
    if (b.op==='connect') {
      requireState(!host && service==='tcp' && b.id>0);
      stream(pc.createDataChannel('stream'),b.id);
    } else if (b.op==='drop') {
      if (b.id && c) {delete streams[b.id];c.close();}
    } else if (c && c.readyState==='open') {
      requireState(service==='udp'?b.id===0:service==='tcp' && b.id>0);
      if (c.bufferedAmount>524288) {
        if (b.id) c.close();
      } else if (!b.data && b.id) {
        paced(0,function(){c.send('eof');emit({type:'ack'});});return;
      }
      else {
        var raw=atob(b.data),bytes=new Uint8Array(raw.length);
        requireState(raw.length>0 && raw.length<=16384);
        for (var i=0;i<bytes.length;i++) bytes[i]=raw.charCodeAt(i);
        paced(bytes.length,function(){c.send(bytes.buffer);emit({type:'ack'});});return;
      }
    }
    emit({type:'ack'});
  }
  function bind(c) {
    if (dc && host && service==='tcp' && dc.readyState==='open' && c.label==='stream') {
      stream(c,++nextId);return;
    }
    if (dc || c.label!==label || c.ordered===false) {c.close();fail();return;}
    dc=c; dc.binaryType='arraybuffer';
    dc.onopen=function(){emit({type:'open'});};
    dc.onclose=dc.onerror=fail;
    dc.onmessage=function(e){
      try {
        if (service==='udp') packet(0,e.data);
        else if (service==='tcp') fail();
        else received(e.data);
      } catch (error) {fail();}
    };
  }
  function local(d){return pc.setLocalDescription(d);}
  function command(b) {
    switch (b.op) {
    case 'limit': bps=Math.max(0,Number(b.bps)||0);break;
    case 'start':
      requireState(!pc);
      if (b.mode==='tcp' || b.mode==='udp') {
        requireState(b.port>=1024 && b.port<=65535 && b.port===Math.floor(b.port));
        service=b.mode;label=service+':'+b.port;
      } else requireState(typeof TextDecoder!=='undefined' && typeof TextEncoder!=='undefined');
      host=b.host;
      pc=new RTCPeerConnection({iceServers:b.servers});
      pc.onicecandidate=function(e){
        if (!e.candidate && !offered) {
          offered=true;
          emit({type:'signal',sdp:pc.localDescription.sdp});
        }
      };
      pc.oniceconnectionstatechange=function(){if (pc.iceConnectionState==='failed') fail();};
      pc.ondatachannel=function(e){bind(e.channel);};
      if (host) {
        bind(pc.createDataChannel(label));
        pc.createOffer().then(local).then(null,fail);
      }
      break;
    case 'connect':case 'packet':case 'drop': serviceCommand(b);break;
    case 'remote':
      pc.setRemoteDescription({type:host?'answer':'offer',sdp:b.sdp}).then(function(){
        if (!host) return pc.createAnswer().then(local);
      }).then(null,fail);
      break;
    case 'text':
      requireState(dc.bufferedAmount<524288);
      paced(new TextEncoder().encode(b.value).length,function(){dc.send(b.value);emit({type:'sent',value:b.value});});break;
    case 'offer':
      requireState(!outgoing);
      outgoing={size:b.size,offset:0};
      sendFrame(1,new TextEncoder().encode(JSON.stringify({name:b.name,size:b.size})));
      break;
    case 'chunk':
      requireState(outgoing && outgoing.accepted && outgoing.offset===b.offset);
      var raw=atob(b.data),bytes=new Uint8Array(raw.length);
      requireState(bytes.length>0 && bytes.length<=16384 && outgoing.offset+bytes.length<=outgoing.size);
      for (var i=0;i<bytes.length;i++) bytes[i]=raw.charCodeAt(i);
      paced(bytes.length,function(){
        sendFrame(2,bytes);outgoing.offset+=bytes.length;
        if (outgoing.offset===outgoing.size) {
          sendFrame(3);outgoing=null;emit({type:'finished'});
        } else nextChunk();
      });
      break;
    case 'accept':
      requireState(incoming && !incoming.bytes);
      incoming.bytes=new Uint8Array(incoming.size);
      sendFrame(4);break;
    case 'decline':
      requireState(incoming && !incoming.bytes);
      incoming=null;sendFrame(5);break;
    case 'read':
      requireState(incoming && incoming.done);
      var start=incoming.offset;
      incoming.offset=Math.min(start+16384,incoming.size);
      emit({type:'data',offset:start,data:binary(incoming.bytes.subarray(start,incoming.offset))});
      if (incoming.offset===incoming.size) incoming=null;
      break;
    case 'poll':break;
    default: fail();
    }
  }
  return function(b){
    try {if (!dead) command(b);} catch (error) {fail();}
    var result={events:events.splice(0,6),more:events.length>0,sentBytes:sentBytes};
    return result;
  };
}());
