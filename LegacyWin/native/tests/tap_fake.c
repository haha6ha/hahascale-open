/* Standalone fixture. The adapter, registry and all IP Helper / driver
 * operations are in memory. Link without IPHLPAPI or ADVAPI32. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <winioctl.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "../tap.h"

#define DEVICE ((HANDLE)(UINT_PTR)99)
#define GUID_TEXT L"{AF2408D5-2E25-4308-8D84-B8AAA012BC2A}"
#define IP 0x0acb0203UL
#define CONTROL 0xcb00710aUL
static struct {
    int pending,attached,media,badName,foreign,open,dhcp,address,deny,occupied,down,duplicate;
    int adds,failAt,delays,deletions,failDelete,cancels,wrongIp,fault,shortWrite,ready,manual,cancelled;
    int dns,failHalf,lostGateway,automatic,classful;
    DWORD mtu,driverMtu,rows;
    MIB_IPFORWARDROW route[24];
    OVERLAPPED *reader,*writer;
    BYTE *readBuffer;
    const BYTE *writeBuffer;
    DWORD writeLength;
} sim;
int classic_cancelled(void) { return sim.cancelled; }

static void add(DWORD net,DWORD mask,DWORD next,DWORD index) {
    MIB_IPFORWARDROW *r=&sim.route[sim.rows++];
    memset(r,0,sizeof(*r));
    r->dwForwardDest=htonl(net);r->dwForwardMask=htonl(mask);r->dwForwardNextHop=htonl(next);
    r->dwForwardIfIndex=index;r->dwForwardMetric1=30;
    r->dwForwardType=MIB_IPROUTE_TYPE_INDIRECT;
    r->dwForwardProto=MIB_IPPROTO_LOCAL;
}
static void reset(void) {
    assert(!sim.open && !sim.media && !sim.attached);
    memset(&sim,0,sizeof(sim));
    sim.dhcp=1;sim.mtu=sim.driverMtu=1500;
    add(0,0,0xc0a80101,17);
    add(0xc0a80100,0xffffff00,0,17);
}
static DWORD fakeAdapters(ULONG family,ULONG flags,void *unused,IP_ADAPTER_ADDRESSES *a,PULONG length) {
    (void)unused;
    assert(!(flags&GAA_FLAG_SKIP_DNS_SERVER));
    assert(family==AF_UNSPEC && *length>=sizeof(*a));
    static IP_ADAPTER_UNICAST_ADDRESS u;
    static struct sockaddr_in sa;
    static struct sockaddr_in resolver;
    static IP_ADAPTER_DNS_SERVER_ADDRESS dns;
    memset(a,0,sizeof(*a));memset(&u,0,sizeof(u));memset(&sa,0,sizeof(sa));
    a->IfIndex=42;a->AdapterName="{AF2408D5-2E25-4308-8D84-B8AAA012BC2A}";
    a->FriendlyName=sim.badName?L"OpenVPN":L"hahascale";
    a->Mtu=sim.mtu;
    a->Flags=sim.dhcp?IP_ADAPTER_DHCP_ENABLED:0;
    a->OperStatus=(sim.media && !sim.down) || sim.occupied ? IfOperStatusUp : IfOperStatusDown;
    if (sim.dns) {
        resolver.sin_family=AF_INET;
        resolver.sin_addr.s_addr=htonl(0xc0a80101);
        dns.Address.lpSockaddr=(struct sockaddr *)&resolver;
        dns.Address.iSockaddrLength=sizeof(resolver);
        a->FirstDnsServerAddress=&dns;
    }
    if (sim.automatic) {
        static IP_ADAPTER_UNICAST_ADDRESS more;
        static struct sockaddr_in local;
        memset(&more,0,sizeof(more));
        local.sin_family=AF_INET;
        local.sin_addr.s_addr=htonl(0xa9fe0102);
        more.Address.lpSockaddr=(struct sockaddr *)&local;
        more.Address.iSockaddrLength=sizeof(local);
        more.DadState=IpDadStateTentative;
        u.Next=&more;
        a->FirstUnicastAddress=&more;
    }
    if (sim.address || sim.attached) {
        a->FirstUnicastAddress=&u;
        sa.sin_family=AF_INET;
        sa.sin_addr.s_addr=htonl(sim.address?0x0a010201:IP);
        u.Address.lpSockaddr=(struct sockaddr *)&sa;
        u.Address.iSockaddrLength=sizeof(sa);
        u.DadState=sim.duplicate?IpDadStateDuplicate:IpDadStatePreferred;
    }
    return 0;
}
static LONG fakeOpenKey(HKEY root,LPCWSTR name,DWORD reserved,REGSAM access,PHKEY out) {
    (void)access; (void)reserved;
    assert(root==HKEY_LOCAL_MACHINE || !wcscmp(name,L"0012"));
    *out=(HKEY)(UINT_PTR)88;
    return 0;
}
static LONG fakeEnum(HKEY k,DWORD index,LPWSTR out,LPDWORD size) {
    (void)k;
    if (index) return ERROR_NO_MORE_ITEMS;
    wcscpy(out,L"0012");*size=4;
    return 0;
}
static LONG fakeGet(HKEY k,LPCWSTR field,LPDWORD type,LPBYTE out,LPDWORD size) {
    (void)k;
    LPCWSTR value=!wcscmp(field,L"NetCfgInstanceId")?GUID_TEXT:
        !wcscmp(field,L"ComponentId")?(sim.foreign?L"wintun":L"tap0901"):
        sim.manual?L"192.168.2.33":L"0.0.0.0";
    *type=REG_SZ;*size=(DWORD)((wcslen(value)+1)*sizeof(WCHAR));
    memcpy(out,value,*size);
    return 0;
}
static DWORD fakeTable(MIB_IPFORWARDTABLE *t,ULONG *size,BOOL order) {
    (void)order;
    assert(*size>=sizeof(sim.route)+8);
    t->dwNumEntries=sim.rows;
    memcpy(t->table,sim.route,sim.rows*sizeof(sim.route[0]));
    return 0;
}
static DWORD fakeBest(DWORD dest,DWORD src,MIB_IPFORWARDROW *out) {
    (void)src;
    if (sim.lostGateway && dest==htonl(0x0acbfffe)) return ERROR_NOT_FOUND;
    int ok=0;
    for (DWORD i=0;i<sim.rows;i++) {
        MIB_IPFORWARDROW *r=&sim.route[i];
        if ((dest&r->dwForwardMask)!=r->dwForwardDest) continue;
        if (!ok || ntohl(out->dwForwardMask)<ntohl(r->dwForwardMask)) {
            *out=*r;ok=1;
        }
    }
    return ok?0:ERROR_NOT_FOUND;
}
static DWORD fakeRoute(MIB_IPFORWARDROW *r) {
    assert(sim.attached && r->dwForwardProto==MIB_IPPROTO_NETMGMT && r->dwForwardMetric1>=30);
    if (++sim.adds==sim.failAt) return ERROR_INVALID_PARAMETER;
    if (r->dwForwardIfIndex==17) {
        assert(r->dwForwardDest==htonl(CONTROL) && r->dwForwardMask==0xffffffffUL);
    } else {
        assert(r->dwForwardIfIndex==42 && r->dwForwardMask==htonl(0x80000000UL));
        assert(r->dwForwardNextHop==htonl(0x0acbfffe));
    }
    sim.route[sim.rows++]=*r;
    return 0;
}
static DWORD fakeDelete(MIB_IPFORWARDROW *r) {
    if (sim.failDelete || (sim.failHalf && r->dwForwardDest==htonl(0x80000000UL))) return ERROR_ACCESS_DENIED;
    for (DWORD i=0;i<sim.rows;i++) {
        if (memcmp(&sim.route[i],r,sizeof(*r))) continue;
        assert(r->dwForwardProto==MIB_IPPROTO_NETMGMT);
        sim.route[i]=sim.route[--sim.rows];
        ++sim.deletions;
        return 0;
    }
    return ERROR_NOT_FOUND;
}
static DWORD fakeIp(IPAddr addr,IPMask mask,DWORD index,PULONG context,PULONG instance) {
    assert(addr==htonl(IP) && mask==htonl(0xffff0000UL) && index==42 && sim.media);
    if (sim.deny) return ERROR_ACCESS_DENIED;
    *context=247;*instance=99;
    sim.attached=1;
    add(0x0acb0000,0xffff0000UL,IP,42);
    sim.route[sim.rows-1].dwForwardType=MIB_IPROUTE_TYPE_DIRECT;
    add(IP,0xffffffffUL,0x7f000001,1);
    if (sim.classful) add(0x0affffff,0xffffffffUL,IP,42); /* seen on XP */
    return 0;
}
static DWORD fakeDeleteIp(ULONG context) {
    assert(context==247 && sim.attached);
    sim.attached=0;
    for (DWORD i=sim.rows;i>0;i--) {
        MIB_IPFORWARDROW *r=&sim.route[i-1];
        if (r->dwForwardProto==MIB_IPPROTO_LOCAL && (r->dwForwardIfIndex==42 || r->dwForwardIfIndex==1))
            *r=sim.route[--sim.rows];
    }
    return 0;
}
static HANDLE fakeOpen(LPCWSTR path,DWORD mode,DWORD share,DWORD flags) {
    assert(!wcscmp(path,L"\\\\.\\Global\\" GUID_TEXT L".tap"));
    assert(mode==(GENERIC_READ|GENERIC_WRITE) && !share && (flags&FILE_FLAG_OVERLAPPED));
    assert(!sim.open);
    sim.open=1;
    return DEVICE;
}
static BOOL fakeClose(HANDLE h) {
    if (h!=DEVICE) return CloseHandle(h);
    assert(sim.open && !sim.reader && !sim.writer);
    sim.open=0;
    return TRUE;
}
static BOOL fakeIoctl(HANDLE h,DWORD code,DWORD *data,DWORD n,DWORD *got) {
    assert(h==DEVICE && sim.open);
    *got=n;
    switch ((code>>2)&0xfff) {
    case 2:assert(n==12);data[0]=9;data[1]=21;break;
    case 3:assert(n==4);*data=sim.driverMtu;break;
    case 6:assert(n==4);sim.media=(int)*data;break;
    case 10:assert(n==12 && data[0]==htonl(IP) && data[1]==htonl(0x0acb0000UL) &&
                   data[2]==htonl(0xffff0000UL));break;
    default:assert(0);
    }
    return TRUE;
}
static DWORD frame(BYTE *packet,int from) {
    DWORD ip=htonl(sim.wrongIp?IP+1:IP);
    memset(packet,0,1500);packet[0]=0x45;packet[2]=5;packet[3]=220;
    memcpy(packet+(from?12:16),&ip,4);
    return 1500;
}
static BOOL fakeRead(HANDLE h,BYTE *p,DWORD n,LPDWORD got,OVERLAPPED *op) {
    assert(h==DEVICE && n>=1500 && !sim.reader);
    if (sim.fault) {SetLastError(ERROR_DEVICE_NOT_CONNECTED);return FALSE;}
    if (!sim.pending) {*got=frame(p,1);return TRUE;}
    sim.reader=op;sim.readBuffer=p;
    SetLastError(ERROR_IO_PENDING);
    return FALSE;
}
static BOOL fakeWrite(HANDLE h,const BYTE *p,DWORD n,LPDWORD got,OVERLAPPED *op) {
    assert(h==DEVICE && !sim.writer && n>=20);
    if (!sim.pending) {*got=n;return TRUE;}
    sim.writer=op;sim.writeBuffer=p;sim.writeLength=n;
    SetLastError(ERROR_IO_PENDING);
    return FALSE;
}
static BOOL fakeResult(HANDLE h,OVERLAPPED *op,LPDWORD n,BOOL wait) {
    assert(h==DEVICE && (op==sim.reader || op==sim.writer));
    if (!wait && !sim.ready) {SetLastError(ERROR_IO_INCOMPLETE);return FALSE;}
    if (op==sim.reader) {sim.reader=NULL;*n=frame(sim.readBuffer,1);}
    else {sim.writer=NULL;*n=sim.writeLength-(DWORD)sim.shortWrite;}
    if (wait) {SetLastError(ERROR_OPERATION_ABORTED);return FALSE;}
    return TRUE;
}
#define GetAdaptersAddresses fakeAdapters
#define RegOpenKeyExW fakeOpenKey
#define RegEnumKeyExW(k,i,s,n,r,c,l,t) fakeEnum(k,i,s,n)
#define RegQueryValueExW(k,name,r,t,d,n) fakeGet(k,name,t,d,n)
#define RegCloseKey(k) ((void)(k))
#define GetIpForwardTable fakeTable
#define GetBestRoute fakeBest
#define CreateIpForwardEntry fakeRoute
#define DeleteIpForwardEntry fakeDelete
#define AddIPAddress fakeIp
#define DeleteIPAddress fakeDeleteIp
#define CreateFileW(p,a,s,r,m,f,h) fakeOpen(p,a,s,f)
#define CloseHandle fakeClose
#define DeviceIoControl(h,c,b,n,o,k,g,t) fakeIoctl(h,c,b,n,g)
#define GetOverlappedResult fakeResult
#define CancelIo(h) ((void)(h), ++sim.cancels)
#define ReadFile fakeRead
#define WriteFile fakeWrite
#define Sleep(ms) ((void)(ms), ++sim.delays)
#include "../tap.c"

static void check_closed(int count) {
    assert(!sim.media && !sim.attached && !sim.open && !sim.writer && !sim.reader);
    assert(sim.rows==(DWORD)count);
    assert(!sim.route[0].dwForwardMask && sim.route[0].dwForwardIfIndex==17);
    assert(sim.route[1].dwForwardIfIndex==17 && sim.route[1].dwForwardDest==htonl(0xc0a80100));
}
static void reject(int error) {
    DWORD old=sim.rows;
    assert(!tap_open(515));
    assert(tap_error()==error);
    check_closed((int)old);
}
int main(void) {
    static BYTE packet[TAP_PACKET_MAX];
    assert(tap_selftest());
    reset();assert(!tap_open(0) && !tap_open(65534));check_closed(2);
    reset();sim.badName=1;reject(TAP_MISSING);
    reset();sim.foreign=1;reject(TAP_WRONG);
    reset();sim.occupied=1;reject(TAP_BUSY);
    reset();sim.address=1;reject(TAP_CONFIG);
    reset();sim.dhcp=0;reject(TAP_CONFIG);
    reset();sim.manual=1;reject(TAP_CONFIG);
    reset();sim.dns=1;reject(TAP_CONFIG);
    reset();sim.cancelled=1;reject(TAP_ADDRESS);
    reset();sim.mtu=1200;reject(TAP_MTU);
    reset();sim.driverMtu=1279;reject(TAP_MTU);
    reset();sim.deny=1;reject(TAP_PRIVILEGE);
    reset();sim.duplicate=1;reject(TAP_ADDRESS);
    reset();add(0x0a000000,0xff000000UL,0,17);reject(TAP_CONFLICT);
    reset();add(0x0acb0008,0xffffffffUL,0,17);reject(TAP_CONFLICT);
    reset();sim.automatic=1;add(0xa9fe0000,0xffff0000UL,0,42);
    assert(tap_open(515) && tap_check());tap_close();check_closed(2);
    reset();sim.automatic=1;sim.address=1;reject(TAP_CONFIG);
    reset();sim.classful=1;assert(tap_open(515) && tap_check());
    /* After a minute XP gives the adapter an automatic address too and moves the route to it. */
    sim.route[sim.rows-1].dwForwardNextHop=htonl(0xa9feb38c);assert(tap_check());
    assert(tap_exit(1,htonl(CONTROL)) && tap_check() && tap_exit(0,0));
    add(0x0affffff,0xffffffffUL,0x0acb0001,42);assert(!tap_check() && tap_error()==TAP_CONFIG);check_closed(2);
    reset();add(0x0affffff,0xffffffffUL,IP,42);reject(TAP_CONFIG);
    reset();assert(tap_open(515));assert(tap_check());
    assert(tap_read(packet)==1500);
    sim.wrongIp=1;assert(!tap_read(packet));sim.wrongIp=0;
    frame(packet,0);assert(!tap_write(packet,1500));packet[2]=0;packet[3]=20;
    assert(tap_write(packet,20)==1);
    sim.pending=1;
    assert(tap_write(packet,20)==1);packet[0]=0;
    assert(sim.writeBuffer[0]==0x45);
    packet[0]=0x45;
    assert(tap_write(packet,20)==0);
    assert(!tap_read(packet) && !tap_read(packet));
    sim.ready=1;
    assert(tap_read(packet)==1500);
    sim.ready=0;
    assert(!tap_read(packet));
    assert(tap_exit(1,htonl(CONTROL)) && tap_check());
    assert(sim.rows==7);
    assert(tap_exit(1,htonl(CONTROL)) && sim.rows==7);
    assert(!tap_exit(1,htonl(CONTROL+1)));
    assert(tap_exit(0,0) && sim.rows==4);
    tap_close();tap_close();check_closed(2);
    assert(sim.cancels && sim.deletions==3);

    for (int i=1;i<=3;i++) {
        reset();sim.failAt=i;assert(tap_open(515));
        assert(!tap_exit(1,htonl(CONTROL)) && tap_error()==TAP_ROUTE && sim.rows==4);
        assert(sim.deletions==i-1 && tap_check());tap_close();check_closed(2);
    }
    reset();assert(tap_open(515));
    assert(!tap_exit(1,htonl(IP)) && tap_error()==TAP_CONTROL);
    add(0,0x80000000UL,0,17);
    assert(!tap_exit(1,htonl(CONTROL)) && tap_error()==TAP_CONFLICT);
    tap_close();check_closed(3);

    reset();add(CONTROL,0xffffffffUL,0xc0a80101,17);
    assert(tap_open(515) && tap_exit(1,htonl(CONTROL)) && sim.adds==2);
    sim.fault=1;
    assert(tap_read(packet)<0 && tap_error()==TAP_IO);
    check_closed(3);
    assert(sim.route[2].dwForwardDest==htonl(CONTROL));

    reset();assert(tap_open(515) && tap_exit(1,htonl(CONTROL)));
    sim.down=1;
    assert(!tap_check() && tap_error()==TAP_ADDRESS);
    check_closed(2);

    reset();assert(tap_open(515) && tap_exit(1,htonl(CONTROL)));
    sim.route[4].dwForwardProto=MIB_IPPROTO_LOCAL; /* another owner replaced the host route */
    assert(!tap_check() && tap_error()==TAP_ROUTE);
    check_closed(3);

    reset();assert(tap_open(515) && tap_exit(1,htonl(CONTROL)));
    sim.failDelete=1;
    assert(!tap_exit(0,0) && tap_error()==TAP_CLEANUP);
    sim.failDelete=0;
    tap_close();check_closed(2);

    reset();assert(tap_open(515) && tap_exit(1,htonl(CONTROL)));
    sim.failHalf=1;
    assert(!tap_exit(0,0) && tap_error()==TAP_CLEANUP);
    assert(sim.deletions==2 && sim.rows==5 && sim.route[4].dwForwardDest==htonl(0x80000000UL));
    sim.failHalf=0;
    tap_close();check_closed(2);

    reset();assert(tap_open(515) && tap_exit(1,htonl(CONTROL)));
    sim.route[6].dwForwardMetric1++;
    tap_close();
    assert(sim.deletions==2 && tap_error()==TAP_CLEANUP);
    check_closed(3);
    assert(sim.route[2].dwForwardMetric1==31);

    reset();assert(tap_open(515));
    sim.dns=1;
    assert(!tap_check() && tap_error()==TAP_CONFIG);
    check_closed(2);

    reset();assert(tap_open(515) && tap_exit(1,htonl(CONTROL)));
    sim.lostGateway=1;
    assert(!tap_check() && tap_error()==TAP_ROUTE);check_closed(2);

    reset();assert(tap_open(515) && tap_exit(1,htonl(CONTROL)));
    sim.route[2].dwForwardType=MIB_IPROUTE_TYPE_INDIRECT;
    assert(!tap_check() && tap_error()==TAP_ROUTE);check_closed(2);
    puts("TAP offline fake: adapter selection, TUN, I/O, temporary routes and rollback passed.");
    return 0;
}
