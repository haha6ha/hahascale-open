/* The adapter only carries unfragmented IPv4. The existing tunnel ACL
 * decides who may talk to whom. Never admit an ExitWire envelope as user
 * traffic or send malformed local frames down the authenticated channel. */
#include <string.h>
#include "packets.h"
typedef unsigned char Byte;
static int u16(const Byte *p) {return (p[0]<<8)|p[1];}
static void put(Byte *p,unsigned value){p[0]=(Byte)(value>>8);p[1]=(Byte)value;}
static unsigned sum(const Byte *p,int n,unsigned acc){
    while(n>1){acc+=u16(p);p+=2;n-=2;}
    if(n)acc+=*p<<8;
    while(acc>>16)acc=(acc&65535)+(acc>>16);
    return (~acc)&65535;
}
static unsigned transport(const Byte *p,int n){return sum(p+12,n-12,(unsigned)(p[9]+n-20));}
int packet_lan(const Byte *p,int n){
    if(!p || n<28 || p[0]!=0x45 || u16(p+2)!=n || (u16(p+6)&0xbfff) || !p[8] || sum(p,20,0))return 0;
    if(p[9]==1)return (p[20]==8 || !p[20] || p[20]==3) && !sum(p+20,n-20,0);
    if(!u16(p+20) || !u16(p+22))return 0;
    if(p[9]==17)return u16(p+24)==n-20 && (!u16(p+26) || !transport(p,n));
    return p[9]==6 && n>=40 && (p[32]>>4)>=5 && 20+4*(p[32]>>4)<=n && !transport(p,n);
}
int packet_valid(const Byte *p,int n,int self,int outgoing){
    if(!p || self<=0 || self>=65534 || n<28 || n>65535 || p[0]!=0x45 || u16(p+2)!=n ||
        (u16(p+6)&0xbfff) || !p[8] || sum(p,20,0))return 0;
    const Byte *local=p+(outgoing?12:16), *peer=p+(outgoing?16:12);
    if(u16(local)!=0x0acb || u16(local+2)!=self)return 0;
    if(u16(peer)==0x0acb && (!u16(peer+2) || u16(peer+2)>=65534 || u16(peer+2)==self))return 0;
    if(p[9]==1)return u16(peer)==0x0acb && (p[20]==8 || !p[20]) && !p[21] && !sum(p+20,n-20,0);
    if(!u16(p+20) || !u16(p+22))return 0;
    if(p[9]==17){
        if(u16(peer)==0x0acb && (u16(p+20)==48373 || u16(p+22)==48373))return 0;
        return u16(p+24)==n-20 && (!u16(p+26) || !transport(p,n));
    }
    return p[9]==6 && n>=40 && (p[32]>>4)>=5 && 20+4*(p[32]>>4)<=n && !transport(p,n);
}
/* RFC 6691. Cap existing SYN/SYN-ACK MSS offers on both sides to the
 * effective IP MTU minus the fixed IPv4/TCP headers. Do not add options. */
int packet_mss(Byte *p,int n){return packet_clamp(p,n,HS_IP_MTU-40);}
int packet_clamp(Byte *p,int n,int mss){
    if(!p || n<28)return 0;
    if(p[9]!=6)return 1;
    if(n<40)return 0;
    if(!(p[33]&2))return 1;
    int limit=20+4*(p[32]>>4),field=0;
    if(limit<40 || limit>n)return 0;
    for(int i=40;i<limit;){
        int kind=p[i];
        if(!kind)break;
        if(kind==1){i++;continue;}
        if(i+1>=limit || p[i+1]<2 || i+p[i+1]>limit)return 0;
        if(kind==2){
            if(field || p[i+1]!=4 || !u16(p+i+2))return 0;
            field=i+2;
        }
        i+=p[i+1];
    }
    if(field && u16(p+field)>mss){
        put(p+field,mss);
        put(p+36,0);put(p+36,transport(p,n));
    }
    return 1;
}
/* Return RFC 1191 fragmentation-needed feedback only to this stack.
 * Reserve the control echo address for the logical router. */
int packet_too_big(Byte out[56],const Byte *p,int n,int self){
    if(n<=HS_IP_MTU || !packet_valid(p,n,self,1) || !(p[6]&0x40) || p[9]==1)return 0;
    memset(out,0,56);
    out[0]=0x45;out[3]=56;out[8]=64;out[9]=1;
    put(out+12,0x0acb);put(out+14,65534);memcpy(out+16,p+12,4);
    out[20]=3;out[21]=4;put(out+26,HS_IP_MTU);memcpy(out+28,p,28);
    put(out+10,sum(out,20,0));put(out+22,sum(out+20,36,0));
    return 1;
}
int packets_selftest(void){
    Byte p[1501]={0x45,0,0,45,0,1,64,0,64,6,0,0,10,203,0,1,10,203,0,2,0xfa,0,1,187};
    p[32]=0x60;p[33]=2;p[40]=2;p[41]=4;put(p+42,1460);p[44]=123;
    put(p+10,sum(p,20,0));put(p+36,transport(p,45));
    if(!packet_valid(p,45,1,1) || !packet_valid(p,45,2,0) || packet_valid(p,45,2,1) ||
       !packet_mss(p,45) || u16(p+42)!=1240 || transport(p,45))return 0;
    p[41]=8;
    if(packet_mss(p,45) || packet_valid(p,45,2,0))return 0;
    p[9]=17;put(p+2,1501);put(p+10,0);put(p+10,sum(p,20,0));put(p+24,1481);
    Byte icmp[56];
    if(!packet_too_big(icmp,p,1501,1) || u16(icmp+26)!=HS_IP_MTU || memcmp(icmp+28,p,28) ||
        sum(icmp,20,0) || sum(icmp+20,36,0))return 0;
    put(p+22,48373);
    if(packet_valid(p,1501,1,1))return 0;
    put(p+22,9876);p[6]=0x20;put(p+10,0);put(p+10,sum(p,20,0));
    return !packet_valid(p,1501,1,1);
}
