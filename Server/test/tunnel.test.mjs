import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {EventEmitter} from 'node:events';
import {DatabaseSync} from 'node:sqlite';
import {createTunnel} from '../tunnel.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
class Socket extends EventEmitter{
  writable=true;destroyed=false;writableLength=0;out=[];
  write(b){this.out.push(Buffer.from(b));return true}
  end(b){if(b)this.write(b);this.destroy()}
  destroy(){if(!this.destroyed){this.destroyed=true;this.writable=false;this.emit('close')}}
  setNoDelay(){} setKeepAlive(){} setTimeout(){} pause(){} resume(){} cork(){} uncork(){}
}
function fixture(t){
  const db=new DatabaseSync(':memory:'),state={now:1e6};
  // The parts of the database that other modules of the server own.
  db.exec(`CREATE TABLE users(id TEXT PRIMARY KEY);
    CREATE TABLE sessions(digest TEXT,owner TEXT,untilMs INTEGER);CREATE TABLE site_accounts(owner TEXT,disabled INTEGER);
    CREATE TABLE inventory(owner TEXT,device TEXT,blocked INTEGER DEFAULT 0,pending INTEGER DEFAULT 0);
    CREATE TABLE site_device_holds(owner TEXT,device TEXT);
    CREATE TABLE peer_limits(owner TEXT,relayPaused INTEGER,directPaused INTEGER,directKiB INTEGER,upKiB INTEGER,downKiB INTEGER,quotaMiB INTEGER);
    CREATE TABLE shares(id TEXT,owner TEXT,receiver TEXT,deviceId TEXT,access TEXT,state TEXT);
    CREATE TABLE share_options(shareId TEXT,tunnel INTEGER,accessUntil INTEGER,version INTEGER,rateKiB INTEGER,quotaMiB INTEGER,usedBytes INTEGER,exitNode INTEGER);
    CREATE TABLE share_pauses(shareId TEXT);
    INSERT INTO users VALUES('mina');INSERT INTO site_accounts VALUES('mina',0);INSERT INTO sessions VALUES('session','mina',9e15);`);
  const all=(sql,...v)=>db.prepare(sql).all(...v),one=(sql,...v)=>db.prepare(sql).get(...v),run=(sql,...v)=>db.prepare(sql).run(...v);
  const tunnel=createTunnel({db,all,one,run,hash,clock:()=>state.now,uid:()=>randomBytes(12).toString('hex'),
    iso:n=>new Date(n).toISOString(),origin:'https://site.test',connectOrigin:'https://v2.site.test',
    requireThat(ok,status,message){if(!ok)throw Object.assign(new Error(message),{status})},
    text:(s,n)=>typeof s==='string'&&s.length<=n,parseAccess:()=>[],access:{restricted:()=>false},
    admin:{transaction(work){db.exec('BEGIN');try{const r=work();db.exec('COMMIT');return r}catch(e){db.exec('ROLLBACK');throw e}},
      decorate(rows){for(const d of rows)run('INSERT INTO inventory(owner,device) VALUES(?,?)',d.ownerId,d.id)}},
    traffic:{allowed:()=>({}),hasTunnelQuota:()=>true,flushTunnels(){},relayRead:read=>read(),tunnel:()=>true},
    views:{number:(viewer,id,slot)=>slot,custom:()=>false}});
  t.after(()=>{tunnel.close();db.close()});
  const device={installation:'1'.repeat(64),name:'pc',os:'Linux',clientVersion:'2.2.0',meshIPv6:true,publicKey:'2'.repeat(64)};
  return {state,run,tunnel,ticket:(more={})=>tunnel.ticket('mina','session',{...device,...more}),
    connect(token,host='v2.site.test'){
      const socket=new Socket();
      tunnel.upgrade({method:'GET',url:'/api/tunnel/socket',httpVersion:'1.1',headers:{host,authorization:'Bearer '+token,
        connection:'Upgrade',upgrade:'websocket','sec-websocket-version':'13','sec-websocket-key':randomBytes(16).toString('base64')}},socket,Buffer.alloc(0));
      return socket;
    },
    saved:()=>JSON.stringify(all("SELECT name FROM sqlite_schema WHERE type='table'").map(({name})=>all('SELECT * FROM '+name)))};
}
const open=socket=>!socket.destroyed&&socket.out[0].toString().startsWith('HTTP/1.1 101');

test('A ticket works once, for 30 seconds and on the right host, and is never stored',t=>{
  const {state,ticket,connect,saved}=fixture(t);
  const {token}=ticket();
  assert.ok(!saved().includes(token)&&!saved().includes(hash(token)));
  assert.ok(open(connect(token)));
  assert.ok(!open(connect(token)),'used');
  assert.ok(!open(connect(ticket().token,'other.test')));
  const late=ticket().token;
  state.now+=30000;
  assert.ok(!open(connect(late)),'expired');
});

test('A device on hold, an ended session or a disabled account cannot connect',t=>{
  const {run,ticket,connect}=fixture(t);
  for(const [stop,start] of [['UPDATE inventory SET blocked=1','UPDATE inventory SET blocked=0'],
    ['UPDATE sessions SET untilMs=0','UPDATE sessions SET untilMs=9e15'],['UPDATE site_accounts SET disabled=1','UPDATE site_accounts SET disabled=0']]){
    const {token}=ticket();
    run(stop);
    assert.ok(!open(connect(token)),stop);
    assert.throws(()=>ticket(),{status:403});
    run(start);
    assert.ok(open(connect(ticket().token)));
  }
});

test('The public key has to be valid',t=>{
  const {ticket}=fixture(t);
  assert.throws(()=>ticket({publicKey:'zz'}),{status:400});
  assert.throws(()=>ticket({meshIPv6:false}),{status:400});
});
