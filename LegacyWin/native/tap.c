/* Existing OpenVPN TAP-Windows only. No driver installation, shell commands,
 * persistent network settings or implicit elevation. XP-compatible IP Helper
 * v1 and overlapped I/O. See ../TAP.md for assumptions and limitations. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <iphlpapi.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "tap.h"

#define TAP_IOCTL(n) CTL_CODE(FILE_DEVICE_UNKNOWN, (n), METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NET_CLASS L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}"
#define NET_POOL 0x0acb0000UL
#define NET_MASK 0xffff0000UL
#define DEFAULT_HALF 0x80000000UL
#define LIMIT_TABLE (4UL * 1024 * 1024)

extern int classic_cancelled(void);

typedef struct {
    OVERLAPPED op;
    int pending;
    DWORD expected;
} Io;

static struct {
    HANDLE device;
    Io in, out;
    unsigned char rx[TAP_PACKET_MAX], tx[1280];
    WCHAR guid[39];
    ULONG index, ip, context;
    int media, added;
    DWORD control;
    MIB_IPFORWARDROW physical, owned[3];
    int routes, exitActive, changed[3];
    struct { MIB_IPFORWARDROW row; int changed; } nets[TAP_NETS];
    int netCount;
} tap;
static int errorCode;

int tap_error(void) { return errorCode; }
static int fail(int code) { errorCode=code; return 0; }
static int permission(DWORD rc,int fallback) {
    return rc==ERROR_ACCESS_DENIED || rc==ERROR_PRIVILEGE_NOT_HELD ? TAP_PRIVILEGE : fallback;
}
static int valid_guid(const char *name) {
    if (!name || strlen(name)!=38 || name[0]!='{' || name[37]!='}') return 0;
    for (int i=1;i<37;i++) {
        if (i==9 || i==14 || i==19 || i==24) { if (name[i]!='-') return 0; }
        else if (!strchr("0123456789abcdefABCDEF",name[i])) return 0;
    }
    return 1;
}
static int read_string(HKEY k,LPCWSTR name,WCHAR value[128]) {
    DWORD type=0,size=128*sizeof(WCHAR);
    return RegQueryValueExW(k,name,NULL,&type,(BYTE *)value,&size)==ERROR_SUCCESS &&
        type==REG_SZ && size>=2 && !(size%sizeof(WCHAR)) && !value[size/sizeof(WCHAR)-1] &&
        wcslen(value)+1==size/sizeof(WCHAR);
}
/* Match the GUID selected by IP Helper to its network class driver, not
 * the adapter's description, which is localized and not a hardware ID. */
static int verify_driver(void) {
    HKEY root;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,NET_CLASS,0,KEY_READ,&root)!=ERROR_SUCCESS) return 0;
    int match=0;
    for (DWORD i=0;i<65536;++i) {
        WCHAR sub[128],value[128];
        DWORD length=128;
        LONG rc=RegEnumKeyExW(root,i,sub,&length,NULL,NULL,NULL,NULL);
        if (rc==ERROR_NO_MORE_ITEMS) break;
        if (rc!=ERROR_SUCCESS || length!=4 || wcsspn(sub,L"0123456789")!=4) continue;
        HKEY k;
        if (RegOpenKeyExW(root,sub,0,KEY_QUERY_VALUE,&k)!=ERROR_SUCCESS) continue;
        if (read_string(k,L"NetCfgInstanceId",value) && !lstrcmpiW(tap.guid,value)) {
            if (match || !read_string(k,L"ComponentId",value) || lstrcmpiW(value,L"tap0901")) {
                RegCloseKey(k); match=0; break;
            }
            match=1;
        }
        RegCloseKey(k);
    }
    RegCloseKey(root);
    return match;
}
/* A disconnected adapter may not expose saved static settings through IP
 * Helper yet. Never activate such a configuration behind the user's back. */
static int blank_value(HKEY key,LPCWSTR field) {
    WCHAR data[256];
    DWORD type=0,n=sizeof(data);
    LONG rc=RegQueryValueExW(key,field,NULL,&type,(BYTE *)data,&n);
    if (rc==ERROR_FILE_NOT_FOUND) return 1;
    if (rc!=ERROR_SUCCESS || (type!=REG_SZ && type!=REG_MULTI_SZ) || n%sizeof(WCHAR)) return 0;
    size_t chars=n/sizeof(WCHAR);
    if (chars && data[chars-1]) return 0;
    for (size_t i=0;i<chars;i+=wcslen(data+i)+1)
        if (data[i] && wcscmp(data+i,L"0.0.0.0")) return 0;
    return 1;
}
static int unconfigured(void) {
    WCHAR key[160]=L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
    HKEY config;
    wcscat(key,tap.guid);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,key,0,KEY_QUERY_VALUE,&config)!=ERROR_SUCCESS) return 0;
    int ok=blank_value(config,L"IPAddress") && blank_value(config,L"DefaultGateway") &&
        blank_value(config,L"NameServer");
    RegCloseKey(config);
    return ok;
}

static IP_ADAPTER_ADDRESSES *adapters(void) {
    ULONG size=16384;
    for (int i=0;i<3 && size && size<=LIMIT_TABLE;i++) {
        IP_ADAPTER_ADDRESSES *a=malloc(size);
        if (!a) break;
        ULONG rc=GetAdaptersAddresses(AF_UNSPEC,GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST,
            NULL,a,&size);
        if (!rc) return a;
        free(a);
        if (rc!=ERROR_BUFFER_OVERFLOW) break;
    }
    return NULL;
}
static int dns_configured(const IP_ADAPTER_ADDRESSES *a) {
    for (const IP_ADAPTER_DNS_SERVER_ADDRESS *d=a->FirstDnsServerAddress;d;d=d->Next) {
        const struct sockaddr *s=d->Address.lpSockaddr;
        if (!s) return 1;
        if (s->sa_family==AF_INET && d->Address.iSockaddrLength>=(int)sizeof(struct sockaddr_in)) {
            if (((const struct sockaddr_in *)s)->sin_addr.s_addr) return 1;
        } else if (s->sa_family==AF_INET6 && d->Address.iSockaddrLength>=(int)sizeof(struct sockaddr_in6)) {
            const unsigned char *ip=(const unsigned char *)&((const struct sockaddr_in6 *)s)->sin6_addr;
            /* Vista can expose the default fec0:0:0:ffff::1 .. ::3 DNS placeholders. */
            static const unsigned char placeholder[15]={0xfe,0xc0,0,0,0,0,0xff,0xff};
            if (memcmp(ip,placeholder,15) || ip[15]<1 || ip[15]>3) return 1;
        } else return 1;
    }
    return 0;
}
/* 169.254.0.0/16. From Vista on, Windows gives such an address to every adapter
 * with automatic settings, also while it is disconnected. */
static int automatic(DWORD ip) { return (ntohl(ip)&NET_MASK)==0xa9fe0000UL; }
static int adapter_status(int initial) {
    IP_ADAPTER_ADDRESSES *all=adapters(),*found=NULL;
    int result=TAP_MISSING;
    for (IP_ADAPTER_ADDRESSES *a=all;a;a=a->Next) {
        if (!a->FriendlyName || wcscmp(a->FriendlyName,L"hahascale")) continue;
        if (found) { result=TAP_WRONG; goto done; }
        found=a;
    }
    if (!found) goto done;
    if (!found->IfIndex || !valid_guid(found->AdapterName)) { result=TAP_WRONG; goto done; }
    if (dns_configured(found)) { result=TAP_CONFIG; goto done; }
    WCHAR guid[39];
    for (int i=0;i<39;i++) guid[i]=(WCHAR)found->AdapterName[i];
    if (initial) {
        wcscpy(tap.guid,guid);
        tap.index=found->IfIndex;
        if (!verify_driver()) { result=TAP_WRONG; goto done; }
        if (found->OperStatus==IfOperStatusUp) { result=TAP_BUSY; goto done; }
        if (!(found->Flags&IP_ADAPTER_DHCP_ENABLED) || !unconfigured()) { result=TAP_CONFIG; goto done; }
    } else if (tap.index!=found->IfIndex || lstrcmpiW(tap.guid,guid)) {
        result=TAP_WRONG; goto done;
    }
    if ((!initial || found->Mtu) && (found->Mtu<TAP_EFFECTIVE_MTU || found->Mtu>TAP_PACKET_MAX)) {
        result=TAP_MTU; goto done;
    }
    result=initial?TAP_OK:TAP_ADDRESS;
    for (IP_ADAPTER_UNICAST_ADDRESS *u=found->FirstUnicastAddress;u;u=u->Next) {
        const struct sockaddr_in *s=(const struct sockaddr_in *)u->Address.lpSockaddr;
        if (!s || u->Address.iSockaddrLength<(int)sizeof(*s) || s->sin_family!=AF_INET) continue;
        DWORD ip=s->sin_addr.s_addr;
        if (!ip || automatic(ip)) continue;
        if (initial || ip!=tap.ip) { result=TAP_CONFIG; break; }
        if (found->OperStatus==IfOperStatusUp && (u->DadState==IpDadStatePreferred ||
                (u->DadState==IpDadStateInvalid && u->Length<=sizeof(*u)))) result=TAP_OK;
    }
done:
    free(all);
    return result;
}

static MIB_IPFORWARDTABLE *table(void) {
    ULONG size=8192;
    for (int i=0;i<3 && size && size<=LIMIT_TABLE;i++) {
        MIB_IPFORWARDTABLE *t=malloc(size);
        if (!t) break;
        DWORD rc=GetIpForwardTable(t,&size,FALSE);
        if (!rc) return t;
        free(t);
        if (rc!=ERROR_INSUFFICIENT_BUFFER) break;
    }
    return NULL;
}
static int overlaps(DWORD network,DWORD mask) {
    DWORD common=mask&NET_MASK;
    return common && (network&common)==(NET_POOL&common);
}
static int route_key(const MIB_IPFORWARDROW *a,const MIB_IPFORWARDROW *b) {
    return a->dwForwardIfIndex==b->dwForwardIfIndex && a->dwForwardDest==b->dwForwardDest &&
        a->dwForwardMask==b->dwForwardMask && a->dwForwardNextHop==b->dwForwardNextHop &&
        a->dwForwardProto==b->dwForwardProto;
}
static int same_route(const MIB_IPFORWARDROW *a,const MIB_IPFORWARDROW *b) {
    return route_key(a,b) && a->dwForwardPolicy==b->dwForwardPolicy &&
        a->dwForwardMetric1==b->dwForwardMetric1 && a->dwForwardType==b->dwForwardType;
}
/* Reject any conflicting route to the mesh, including subnets narrower
 * than /16. Never override a pre-existing split default. */
static int inspect_routes(int opening,int exiting) {
    MIB_IPFORWARDTABLE *t=table();
    if (!t) return TAP_ROUTE;
    int result=TAP_OK,seen=0,linked=0;
    for (DWORD i=0;i<t->dwNumEntries;i++) {
        const MIB_IPFORWARDROW *row=&t->table[i];
        int owned=0;
        for (int j=0;j<tap.routes;j++) if (same_route(row,&tap.owned[j])) { seen++; owned=1; break; }
        for (int j=0;!owned && j<tap.netCount;j++) owned=same_route(row,&tap.nets[j].row);
        if (owned) continue;
        DWORD dest=ntohl(row->dwForwardDest),mask=ntohl(row->dwForwardMask);
        if (row->dwForwardIfIndex==tap.index && dest==NET_POOL && mask==NET_MASK &&
                row->dwForwardType==MIB_IPROUTE_TYPE_DIRECT) linked=1;
        if (exiting && mask==DEFAULT_HALF) { result=TAP_CONFLICT; break; }
        if (row->dwForwardIfIndex!=tap.index) {
            /* XP can route its own unicast /32 via the loopback interface. */
            if (!opening && row->dwForwardDest==tap.ip && mask==0xffffffffUL &&
                    (ntohl(row->dwForwardNextHop)>>24)==127) continue;
            if (overlaps(dest,mask)) { result=TAP_CONFLICT; break; }
        } else if (!opening && dest==0x0affffffUL && mask==0xffffffffUL &&
                (row->dwForwardNextHop==tap.ip || automatic(row->dwForwardNextHop))) {
            /* XP adds the broadcast address of the whole of 10.0.0.0/8 with our address. A minute
             * later it also sets an automatic address and sends this route there. */
            continue;
        } else if (dest<0xe0000000UL && !automatic(row->dwForwardDest) && (opening || !mask || (dest&NET_MASK)!=NET_POOL)) {
            result=TAP_CONFIG; break;
        }
    }
    free(t);
    if (!result && (seen!=tap.routes || (!opening && !linked))) result=TAP_ROUTE;
    return result;
}
static int control_ok(void) {
    MIB_IPFORWARDROW path;
    return !GetBestRoute(tap.control,0,&path) && path.dwForwardIfIndex==tap.physical.dwForwardIfIndex &&
        path.dwForwardNextHop==tap.physical.dwForwardNextHop && path.dwForwardIfIndex!=tap.index;
}
static int has_subnet(MIB_IPFORWARDROW *row) {
    return !GetBestRoute(htonl(NET_POOL|65534),0,row) && row->dwForwardIfIndex==tap.index &&
        row->dwForwardType==MIB_IPROUTE_TYPE_DIRECT &&
        row->dwForwardDest==htonl(NET_POOL) && row->dwForwardMask==htonl(NET_MASK);
}
static DWORD create_route(MIB_IPFORWARDROW *out,DWORD network,DWORD mask,DWORD next,DWORD index,DWORD type,DWORD metric) {
    MIB_IPFORWARDROW row={0};
    row.dwForwardDest=network;row.dwForwardMask=mask;row.dwForwardNextHop=next;
    row.dwForwardIfIndex=index;row.dwForwardType=type;row.dwForwardProto=MIB_IPPROTO_NETMGMT;
    row.dwForwardMetric1=metric;
    row.dwForwardMetric2=row.dwForwardMetric3=row.dwForwardMetric4=row.dwForwardMetric5=(DWORD)-1;
    *out=row;
    return CreateIpForwardEntry(&row);
}
static int add_route(DWORD network,DWORD mask,DWORD next,DWORD index,DWORD type,DWORD metric) {
    MIB_IPFORWARDROW row;
    DWORD rc=create_route(&row,network,mask,next,index,type,metric);
    if (rc) return fail(permission(rc,TAP_ROUTE));
    tap.changed[tap.routes]=0;
    tap.owned[tap.routes++]=row;
    return 1;
}
/* Delete only rows we actually inserted and still recognize. A third-party
 * replacement must not be deleted, even when its prefix is identical. */
static int remove_one(const MIB_IPFORWARDROW *row,int *changed) {
    int deleted=0;
    for (int attempt=0;attempt<4;attempt++) {
        MIB_IPFORWARDTABLE *t=table();
        if (!t) continue;
        MIB_IPFORWARDROW *match=NULL;
        for (DWORD i=0;i<t->dwNumEntries;i++) {
            if (!route_key(row,&t->table[i])) continue;
            if (match || !same_route(row,&t->table[i])) *changed=1;
            match=&t->table[i];
        }
        if (!match) { free(t); return 1; }
        if (deleted || *changed || attempt==3) {
            /* A modified or recreated row must not be deleted, even if
             * somebody changes it back before the next cleanup pass. */
            if (deleted) *changed=1;
            free(t);
            break;
        }
        DWORD rc=DeleteIpForwardEntry(match);
        deleted=rc==NO_ERROR || rc==ERROR_NOT_FOUND;
        free(t);
    }
    return 0;
}
static int remove_routes(void) {
    tap.exitActive=0;
    for (int i=tap.routes-1;i>=0;--i) {
        if (!remove_one(&tap.owned[i],&tap.changed[i])) continue;
        --tap.routes;
        for (int j=i;j<tap.routes;j++) {
            tap.owned[j]=tap.owned[j+1];
            tap.changed[j]=tap.changed[j+1];
        }
    }
    if (tap.routes) return fail(TAP_CLEANUP);
    tap.control=0;
    return 1;
}

/* Somebody else's change of such a route is theirs to undo. */
static void remove_net(int i) {
    remove_one(&tap.nets[i].row,&tap.nets[i].changed);
    tap.nets[i]=tap.nets[--tap.netCount];
}
int tap_nets(const unsigned long *nets,const unsigned long *masks,int count) {
    MIB_IPFORWARDROW link;
    int ok=1;
    for (int i=tap.netCount-1;i>=0;i--) {
        int wanted=0;
        for (int j=0;j<count;j++) wanted|=nets[j]==tap.nets[i].row.dwForwardDest && masks[j]==tap.nets[i].row.dwForwardMask;
        if (!wanted) remove_net(i);
    }
    if (!count) return 1;
    MIB_IPFORWARDTABLE *t=table();
    if (!tap.device || !tap.added || !t || !has_subnet(&link)) { free(t); return 0; }
    for (int j=0;j<count;j++) {
        int there=0;
        for (int i=0;i<tap.netCount;i++) there|=nets[j]==tap.nets[i].row.dwForwardDest && masks[j]==tap.nets[i].row.dwForwardMask;
        for (DWORD i=0;i<t->dwNumEntries;i++) there|=nets[j]==t->table[i].dwForwardDest && masks[j]==t->table[i].dwForwardMask;
        if (there) continue;
        if (tap.netCount==TAP_NETS || create_route(&tap.nets[tap.netCount].row,nets[j],masks[j],htonl(NET_POOL|65534),tap.index,
                MIB_IPROUTE_TYPE_INDIRECT,link.dwForwardMetric1)) { ok=0; continue; }
        tap.nets[tap.netCount++].changed=0;
    }
    free(t);
    return ok;
}
int tap_exit(int enabled,unsigned long controlIPv4) {
    if (!enabled) return remove_routes();
    if (!tap.device || !tap.added) return fail(TAP_DRIVER);
    if (tap.routes) return tap.exitActive && tap.control==controlIPv4 && control_ok()?1:fail(TAP_CONTROL);
    DWORD addr=ntohl(controlIPv4);
    if (!(addr>>24) || (addr>>24)==127 || addr>=0xe0000000UL ||
            (addr&NET_MASK)==NET_POOL) return fail(TAP_CONTROL);
    int check=inspect_routes(0,1);
    if (check) return fail(check);
    MIB_IPFORWARDROW *p=&tap.physical,link;
    DWORD gateway=htonl(NET_POOL|65534);
    if (!has_subnet(&link)) return fail(TAP_ROUTE);
    if (GetBestRoute(controlIPv4,0,p) || !p->dwForwardIfIndex || p->dwForwardIfIndex==tap.index ||
            p->dwForwardType==MIB_IPROUTE_TYPE_INVALID) return fail(TAP_CONTROL);
    tap.control=controlIPv4;
    /* Install the control bypass first, preserving any original host route.
     * The OS's default gateway and DNS configuration are never changed. */
    if (p->dwForwardMask!=0xffffffffUL && !add_route(controlIPv4,0xffffffffUL,p->dwForwardNextHop,
            p->dwForwardIfIndex,p->dwForwardType,p->dwForwardMetric1)) goto rollback;
    if (!control_ok()) { errorCode=TAP_CONTROL; goto rollback; }
    for (DWORD half=0;half<2;half++) {
        if (!add_route(htonl(half?DEFAULT_HALF:0),htonl(DEFAULT_HALF),gateway,tap.index,
                MIB_IPROUTE_TYPE_INDIRECT,link.dwForwardMetric1)) goto rollback;
        if (!control_ok()) { errorCode=TAP_CONTROL; goto rollback; }
    }
    check=inspect_routes(0,1);
    if (check) { errorCode=check;goto rollback; }
    tap.exitActive=1;
    errorCode=TAP_OK;
    return 1;
rollback:
    remove_routes();
    return 0;
}

/* All OVERLAPPED structures and write buffers outlive pending operations. */
static int ioctl_call(DWORD request,void *buf,DWORD length,DWORD minimum) {
    OVERLAPPED op={0};
    DWORD got=0;
    op.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
    if (!op.hEvent) return 0;
    BOOL ok=DeviceIoControl(tap.device,request,buf,length,buf,length,&got,&op);
    if (!ok && GetLastError()==ERROR_IO_PENDING) {
        if (WaitForSingleObject(op.hEvent,2000)==WAIT_OBJECT_0)
            ok=GetOverlappedResult(tap.device,&op,&got,FALSE);
        else {
            CancelIo(tap.device);
            GetOverlappedResult(tap.device,&op,&got,TRUE);
        }
    }
    CloseHandle(op.hEvent);
    return ok && got>=minimum;
}
static void finish(Io *io) {
    DWORD n;
    if (io->pending) GetOverlappedResult(tap.device,&io->op,&n,TRUE);
    if (io->op.hEvent) CloseHandle(io->op.hEvent);
    memset(io,0,sizeof(*io));
}
void tap_close(void) {
    while (tap.netCount) remove_net(tap.netCount-1);
    remove_routes();
    if (!tap.device) return;
    CancelIo(tap.device);
    finish(&tap.in);
    finish(&tap.out);
    if (tap.added) {
        DWORD rc=DeleteIPAddress(tap.context);
        if (rc && rc!=ERROR_NOT_FOUND && rc!=ERROR_DEV_NOT_EXIST) errorCode=TAP_CLEANUP;
    }
    if (tap.media) {
        ULONG status=0;
        if (!ioctl_call(TAP_IOCTL(6),&status,sizeof(status),0)) errorCode=TAP_CLEANUP;
    }
    CloseHandle(tap.device);
    tap.device=NULL;
    tap.added=tap.media=0;
    SecureZeroMemory(tap.rx,sizeof(tap.rx));
    SecureZeroMemory(tap.tx,sizeof(tap.tx));
    if (tap.routes) remove_routes(); /* after media down the TAP rows may already be gone */
}
static int abort_tap(int code) {
    errorCode=code;
    tap_close();
    return 0;
}
int tap_open(int selfSlot) {
    if (tap.device) return fail(TAP_BUSY);
    if (tap.routes && !remove_routes()) return 0;
    if (selfSlot<1 || selfSlot>=65534) return fail(TAP_ADDRESS);
    memset(&tap,0,sizeof(tap));
    tap.ip=htonl(NET_POOL|(DWORD)selfSlot);
    int rc=adapter_status(1);
    if (!rc) rc=inspect_routes(1,0);
    if (rc) return fail(rc);
    WCHAR path[64]=L"\\\\.\\Global\\";
    wcscat(path,tap.guid);
    wcscat(path,L".tap");
    HANDLE handle=CreateFileW(path,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,
            FILE_ATTRIBUTE_SYSTEM|FILE_FLAG_OVERLAPPED,NULL);
    if (handle==INVALID_HANDLE_VALUE) {
        DWORD reason=GetLastError();
        return fail(permission(reason,reason==ERROR_SHARING_VIOLATION?TAP_BUSY:TAP_DRIVER));
    }
    tap.device=handle;
    tap.in.op.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
    tap.out.op.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
    if (!tap.in.op.hEvent || !tap.out.op.hEvent) return abort_tap(TAP_DRIVER);
    ULONG version[3]={0},mtu=0,media=1;
    if (!ioctl_call(TAP_IOCTL(2),version,sizeof(version),sizeof(version)) || version[0]!=9 ||
        !ioctl_call(TAP_IOCTL(3),&mtu,sizeof(mtu),sizeof(mtu))) return abort_tap(TAP_DRIVER);
    if (mtu<TAP_EFFECTIVE_MTU || mtu>TAP_PACKET_MAX) return abort_tap(TAP_MTU);
    ULONG tun[3]={tap.ip,htonl(NET_POOL),htonl(NET_MASK)};
    if (!ioctl_call(TAP_IOCTL(10),tun,sizeof(tun),0)) return abort_tap(TAP_DRIVER);
    tap.media=1;
    if (!ioctl_call(TAP_IOCTL(6),&media,sizeof(media),0)) return abort_tap(TAP_DRIVER);
    ULONG instance=0;
    DWORD err;
    for (int attempt=0;;attempt++) {
        if (classic_cancelled()) return abort_tap(TAP_ADDRESS);
        err=AddIPAddress(tap.ip,htonl(NET_MASK),tap.index,&tap.context,&instance);
        if (attempt>=9 || (err!=ERROR_DEV_NOT_EXIST && err!=ERROR_NOT_READY)) break;
        Sleep(100);
    }
    if (err) return abort_tap(permission(err,err==ERROR_INVALID_HANDLE?TAP_PRIVILEGE:TAP_ADDRESS));
    tap.added=1;
    /* Success alone does not guarantee usable addressing on XP or Vista.
     * Wait for link, duplicate-address detection and the on-link route. */
    for (int tries=0;tries<36;tries++) {
        if (classic_cancelled()) return abort_tap(TAP_ADDRESS);
        rc=adapter_status(0);
        if (rc && rc!=TAP_ADDRESS) return abort_tap(rc);
        if (!rc) {
            MIB_IPFORWARDROW pathRow;
            if (has_subnet(&pathRow)) {
                rc=inspect_routes(0,0);
                if (rc) return abort_tap(rc);
                errorCode=TAP_OK;
                return 1;
            }
            rc=TAP_ROUTE;
        }
        Sleep(100);
    }
    return abort_tap(rc);
}
int tap_check(void) {
    if (!tap.device) return fail(TAP_DRIVER);
    int code=adapter_status(0);
    MIB_IPFORWARDROW subnet;
    if (!code && !has_subnet(&subnet)) code=TAP_ROUTE;
    if (!code) code=inspect_routes(0,tap.routes!=0);
    if (!code && tap.routes && (!tap.exitActive || !control_ok())) code=TAP_CONTROL;
    if (code) return abort_tap(code);
    return 1;
}

static int packet_ok(const unsigned char *p,int n,int offset) {
    return p && n>=20 && n<=TAP_PACKET_MAX && p[0]>>4==4 && (p[0]&15)>=5 &&
        (p[0]&15)*4<=n && p[2]*256+p[3]==n && !memcmp(p+offset,&tap.ip,4);
}
static int poll_io(Io *io,DWORD *n) {
    if (!io->pending) return 1;
    if (!GetOverlappedResult(tap.device,&io->op,n,FALSE)) {
        if (GetLastError()==ERROR_IO_INCOMPLETE) return 0;
        io->pending=0;
        return -1;
    }
    io->pending=0;
    return *n && (!io->expected || *n==io->expected)?1:-1;
}
static void prepare_io(Io *io) {
    HANDLE event=io->op.hEvent;
    ResetEvent(event);
    memset(&io->op,0,sizeof(io->op));
    io->op.hEvent=event;
}
static int io_failure(void) {
    abort_tap(TAP_IO);
    return -1;
}
int tap_read(unsigned char packet[TAP_PACKET_MAX]) {
    DWORD n=0;
    if (!tap.device || !packet) return -1;
    if (poll_io(&tap.out,&n)<0) return io_failure();
    if (tap.in.pending) {
        int status=poll_io(&tap.in,&n);
        if (status<0) return io_failure();
        if (!status) return 0;
    } else {
        prepare_io(&tap.in);
        if (!ReadFile(tap.device,tap.rx,sizeof(tap.rx),&n,&tap.in.op)) {
            if (GetLastError()!=ERROR_IO_PENDING) return io_failure();
            tap.in.pending=1;
            return 0;
        }
    }
    if (!n) return io_failure();
    if (!packet_ok(tap.rx,(int)n,12)) return 0;
    memcpy(packet,tap.rx,n);
    return (int)n;
}
int tap_write(const unsigned char *packet,int length) {
    if (!tap.device) return -1;
    if (length>(int)sizeof(tap.tx) || !packet_ok(packet,length,16)) return 0;
    DWORD sent=0;
    int status=poll_io(&tap.out,&sent);
    if (status<0) return io_failure();
    if (!status) return 0;
    prepare_io(&tap.out);
    tap.out.expected=(DWORD)length;
    memcpy(tap.tx,packet,(size_t)length);
    if (WriteFile(tap.device,tap.tx,(DWORD)length,&sent,&tap.out.op))
        return sent==(DWORD)length?1:io_failure();
    if (GetLastError()!=ERROR_IO_PENDING) return io_failure();
    tap.out.pending=1;
    return 1;
}

const wchar_t *tap_help(int error,int chinese) {
    static const WCHAR *const help[][2]={
        {L"Adapter ready.",L"虚拟网卡已就绪。"},
        {L"Enable a dedicated TAP-Windows adapter in Network Connections and name it hahascale.",
         L"请在“网络连接”中启用专用的 TAP-Windows 网卡，并将连接名称改为 hahascale。"},
        {L"Use exactly one adapter named hahascale with component ID tap0901.",
         L"请只保留一张名为 hahascale 的专用 TAP-Windows 网卡，组件 ID 必须为 tap0901。"},
        {L"Adapter in use. Disconnect the other VPN or use another dedicated TAP adapter.",
         L"网卡正被占用，请断开其他 VPN，或使用独立的 TAP 网卡。"},
        {L"Use an idle TAP adapter with automatic IPv4 and no existing addresses or routes.",
         L"请使用空闲的专用 TAP 网卡，IPv4 设为自动获取，不配置其他地址和路由。"},
        {L"Access denied. Close the app and run the trusted client as an administrator.",
         L"权限不足。请退出程序，核实客户端来源后以管理员身份运行。"},
        {L"Check the dedicated TAP adapter's MTU. Its default of 1500 is supported. Minimum 1280.",
         L"请检查专用 TAP 网卡的 MTU，最低 1280，可使用默认的 1500。"},
        {L"Another network overlaps 10.203.0.0/16 or uses a split default. Disconnect it before retrying.",
         L"已有网络占用 10.203.0.0/16 或半网段默认路由，请先断开冲突网络。"},
        {L"Could not open TAP-Windows 9. Check the driver, media status and adapter name.",
         L"无法打开 TAP-Windows 9。请核对驱动、媒体状态和连接名称。"},
        {L"Temporary IPv4 address unavailable. Check the link and duplicate addresses.",
         L"临时 IPv4 地址未生效。请检查网卡链路和地址冲突。"},
        {L"Cannot verify temporary routes. Check VPN conflicts and administrator rights.",
         L"临时路由未生效。请检查 VPN 冲突及管理员权限。"},
        {L"Cannot keep a route to the control server. Check the local gateway and reconnect.",
         L"无法保留控制端连接。请检查本机网关并重新连接。"},
        {L"Adapter I/O failed. Check the driver and reconnect.",
         L"虚拟网卡读写失败，请检查驱动并重新连接。"},
        {L"Could not clean up every temporary change. Restart Windows before reconnecting.",
         L"临时网络设置未能全部清理，请重新启动 Windows 再连接。"}
    };
    if (error<0 || error>TAP_CLEANUP) error=TAP_DRIVER;
    return help[error][!!chinese];
}
int tap_selftest(void) {
    return valid_guid("{38306383-3BC9-44aa-95F0-673F6B447073}") &&
        !valid_guid("{38306383-3BC9-44aa-95F0-673F6B44707\\}") &&
        !valid_guid("tap0901") && overlaps(NET_POOL,NET_MASK) &&
        overlaps(0x0a000000UL,0xff000000UL) && overlaps(NET_POOL+8,0xffffffffUL) &&
        !overlaps(0,0) && !overlaps(0xc0a80100UL,0xffffff00UL) &&
        tap_help(TAP_CLEANUP,1)[0] && tap_help(TAP_MTU,0)[0];
}
