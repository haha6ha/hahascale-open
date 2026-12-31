// Members close their own account. It stops working at once and is erased with everything that belongs to it after a
// while. Until then an administrator can still restore it, and look into abuse.
export const closureDays=30;
export function createClosures({all,one,run,clock,transaction,access,views,log,tunnel,links,machineRoutes,traffic,notifications,suspend}){
  const kept=new Set(['users','tunnel_addresses','link_names','link_certificates']);
  // Every table names its account in one of these columns, so that a new table is covered as well.
  const owned=all("SELECT m.name AS tab,c.name AS col FROM sqlite_schema m JOIN pragma_table_info(m.name) c WHERE m.type='table' "+
    "AND c.name IN ('owner','ownerId','viewer','creator','recipient','receiver','actor','author')").filter(x=>!kept.has(x.tab));
  function erase(id){
    for(const {id:link} of links?.list(id)||[])links.remove(id,link);
    transaction(()=>{
      // Tables refer to each other. Only the result has to be consistent.
      run('PRAGMA defer_foreign_keys=ON');
      const nodes=tunnel?all('SELECT id FROM tunnel_nodes WHERE owner=?',id).map(d=>d.id):[];
      const devices=nodes.concat(all('SELECT id FROM devices WHERE ownerId=?',id).map(d=>d.id));
      for(const s of all("SELECT receiver,deviceName FROM shares WHERE owner=? AND receiver!=? AND state='accepted'",id,id))log(s.receiver,'共享设备移除',s.deviceName);
      notifications.pauseOwner(id);
      for(const node of nodes)tunnel.revokeNode(id,node,false);
      for(const device of devices){
        views.forget(device);
        machineRoutes.remove(id,device);
        run('DELETE FROM stars WHERE device=?',device);
      }
      traffic.forget(id);
      for(const {tab,col} of owned)run(`DELETE FROM "${tab}" WHERE "${col}"=?`,id);
      // Addresses and link names stay reserved for a while, but no longer say for whom.
      for(const table of ['tunnel_addresses','link_names','link_certificates'])
        if(one("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?",table))run(`UPDATE ${table} SET owner='' WHERE owner=?`,id);
      run('DELETE FROM users WHERE id=?',id);
    });
    access.changed(id);
    tunnel?.refreshDirect();
  }
  // Others no longer see the marker of a closed account, nor feedback that was public.
  function close(user){
    transaction(()=>{
      suspend(user);
      run('INSERT INTO account_closures VALUES(?,?)',user.id,clock());
      run('DELETE FROM map_points WHERE owner=?',user.id);
      run('UPDATE feedback SET public=0 WHERE owner=?',user.id);
      log(user.id,'注销账号',closureDays+' 天后永久删除');
    });
  }
  function sweep(){
    for(const {owner} of all('SELECT owner FROM account_closures WHERE at<=?',clock()-closureDays*86400000))erase(owner);
  }
  return {close,sweep};
}
