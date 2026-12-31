import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {closureDays,createClosures} from '../account.mjs';

test('A closed account is suspended at once and erased from every table after 30 days',t=>{
  const db=new DatabaseSync(':memory:');
  t.after(()=>db.close());
  db.exec(`CREATE TABLE users(id TEXT PRIMARY KEY);
    CREATE TABLE account_closures(owner TEXT PRIMARY KEY REFERENCES users ON DELETE CASCADE,at INTEGER);
    CREATE TABLE devices(id TEXT,ownerId TEXT REFERENCES users);
    CREATE TABLE shares(id TEXT,owner TEXT REFERENCES users,receiver TEXT REFERENCES users,deviceName TEXT,state TEXT);
    CREATE TABLE stars(viewer TEXT REFERENCES users,device TEXT);
    CREATE TABLE map_points(owner TEXT REFERENCES users);
    CREATE TABLE feedback(owner TEXT REFERENCES users,public INTEGER);
    CREATE TABLE added_later(creator TEXT REFERENCES users);
    CREATE TABLE tunnel_nodes(id TEXT,owner TEXT REFERENCES users);
    CREATE TABLE tunnel_addresses(address INTEGER,owner TEXT);
    PRAGMA foreign_keys=ON;`);
  for(const id of ['mina','sam'])db.exec(`INSERT INTO users VALUES('${id}');INSERT INTO devices VALUES('${id}-pc','${id}');
    INSERT INTO tunnel_nodes VALUES('${id}-pc','${id}');INSERT INTO tunnel_addresses VALUES(1,'${id}');
    INSERT INTO map_points VALUES('${id}');INSERT INTO feedback VALUES('${id}',1);INSERT INTO added_later VALUES('${id}');`);
  db.exec("INSERT INTO shares VALUES('1','mina','sam','mina-pc','accepted'),('2','sam','mina','sam-pc','accepted');INSERT INTO stars VALUES('sam','mina-pc')");
  const all=(sql,...v)=>db.prepare(sql).all(...v),one=(sql,...v)=>db.prepare(sql).get(...v);
  let now=0;
  const suspended=[],revoked=[],none=()=>{};
  const closures=createClosures({all,one,run:(sql,...v)=>db.prepare(sql).run(...v),clock:()=>now,
    transaction(work){db.exec('BEGIN');try{const r=work();db.exec('COMMIT');return r}catch(e){db.exec('ROLLBACK');throw e}},
    suspend:user=>suspended.push(user.id),access:{changed:none},views:{forget:none},log:none,links:null,machineRoutes:{remove:none},
    traffic:{forget:none},notifications:{pauseOwner:none},
    tunnel:{refreshDirect:none,revokeNode(owner,id){revoked.push(id);db.prepare('DELETE FROM tunnel_nodes WHERE id=?').run(id)}}});
  closures.close({id:'mina'});
  assert.deepEqual(suspended,['mina']);
  assert.equal(one("SELECT count(*) n FROM map_points WHERE owner='mina'").n,0);
  assert.equal(one("SELECT public FROM feedback WHERE owner='mina'").public,0);
  now=closureDays*86400000-1;closures.sweep();
  assert.ok(one("SELECT 1 FROM users WHERE id='mina'"),'can still be restored');
  now++;closures.sweep();
  assert.deepEqual(revoked,['mina-pc']);
  for(const {name} of all("SELECT name FROM sqlite_schema WHERE type='table'")){
    const text=JSON.stringify(all('SELECT * FROM '+name));
    assert.ok(!text.includes('mina'),name+' still names the account');
    if(!['account_closures','shares','stars'].includes(name))assert.ok(text.includes('sam')||name==='tunnel_addresses',name);
  }
});
