const tr=text=>text; // The website translates the message here.

// The password stays in this page. The server gives the salt of the account and
// only receives the result of scrypt (N=32768, r=8, p=3).
const N=32768,R=8,P=3,words=32*R;

async function pbkdf2(password,salt,length){
  const key=await crypto.subtle.importKey("raw",password,"PBKDF2",false,["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt,iterations:1},key,length*8));
}
// x ^= b[at..at+16], then Salsa20/8.
function salsa(x,b,at){
  let a0=x[0]^=b[at],a1=x[1]^=b[at+1],a2=x[2]^=b[at+2],a3=x[3]^=b[at+3],
    a4=x[4]^=b[at+4],a5=x[5]^=b[at+5],a6=x[6]^=b[at+6],a7=x[7]^=b[at+7],
    a8=x[8]^=b[at+8],a9=x[9]^=b[at+9],a10=x[10]^=b[at+10],a11=x[11]^=b[at+11],
    a12=x[12]^=b[at+12],a13=x[13]^=b[at+13],a14=x[14]^=b[at+14],a15=x[15]^=b[at+15],t;
  for(let i=0;i<4;i++){
    t=a0+a12|0;a4^=t<<7|t>>>25;t=a4+a0|0;a8^=t<<9|t>>>23;t=a8+a4|0;a12^=t<<13|t>>>19;t=a12+a8|0;a0^=t<<18|t>>>14;
    t=a5+a1|0;a9^=t<<7|t>>>25;t=a9+a5|0;a13^=t<<9|t>>>23;t=a13+a9|0;a1^=t<<13|t>>>19;t=a1+a13|0;a5^=t<<18|t>>>14;
    t=a10+a6|0;a14^=t<<7|t>>>25;t=a14+a10|0;a2^=t<<9|t>>>23;t=a2+a14|0;a6^=t<<13|t>>>19;t=a6+a2|0;a10^=t<<18|t>>>14;
    t=a15+a11|0;a3^=t<<7|t>>>25;t=a3+a15|0;a7^=t<<9|t>>>23;t=a7+a3|0;a11^=t<<13|t>>>19;t=a11+a7|0;a15^=t<<18|t>>>14;
    t=a0+a3|0;a1^=t<<7|t>>>25;t=a1+a0|0;a2^=t<<9|t>>>23;t=a2+a1|0;a3^=t<<13|t>>>19;t=a3+a2|0;a0^=t<<18|t>>>14;
    t=a5+a4|0;a6^=t<<7|t>>>25;t=a6+a5|0;a7^=t<<9|t>>>23;t=a7+a6|0;a4^=t<<13|t>>>19;t=a4+a7|0;a5^=t<<18|t>>>14;
    t=a10+a9|0;a11^=t<<7|t>>>25;t=a11+a10|0;a8^=t<<9|t>>>23;t=a8+a11|0;a9^=t<<13|t>>>19;t=a9+a8|0;a10^=t<<18|t>>>14;
    t=a15+a14|0;a12^=t<<7|t>>>25;t=a12+a15|0;a13^=t<<9|t>>>23;t=a13+a12|0;a14^=t<<13|t>>>19;t=a14+a13|0;a15^=t<<18|t>>>14;
  }
  x[0]+=a0;x[1]+=a1;x[2]+=a2;x[3]+=a3;x[4]+=a4;x[5]+=a5;x[6]+=a6;x[7]+=a7;
  x[8]+=a8;x[9]+=a9;x[10]+=a10;x[11]+=a11;x[12]+=a12;x[13]+=a13;x[14]+=a14;x[15]+=a15;
}
function mix(from,to,x){
  x.set(from.subarray(words-16));
  for(let i=0;i<2*R;i++){
    salsa(x,from,i*16);
    to.set(x,(i>>1)*16+(i&1)*R*16);
  }
}
// scrypt counts in little-endian words.
function swap(bytes){
  if(new Uint8Array(Uint32Array.of(1).buffer)[0])return;
  for(let i=0;i<bytes.length;i+=4)bytes.subarray(i,i+4).reverse();
}
// The page keeps answering while this runs.
function pause(){
  return new Promise(done=>{
    const {port1,port2}=new MessageChannel();
    port1.onmessage=()=>{port1.close();done();};
    port2.postMessage(0);
  });
}

export async function passwordProof(password,salt){
  const encoder=new TextEncoder(),secret=encoder.encode(password);
  const bytes=await pbkdf2(secret,encoder.encode(salt),P*words*4);
  swap(bytes);
  const all=new Uint32Array(bytes.buffer),v=new Uint32Array(N*words),x=new Uint32Array(16);
  for(let p=0;p<P;p++){
    const block=all.subarray(p*words,(p+1)*words);
    let a=block.slice(),b=new Uint32Array(words);
    for(let i=0;i<N;i++){
      v.set(a,i*words);mix(a,b,x);[a,b]=[b,a];
      if((i&4095)===4095)await pause();
    }
    for(let i=0;i<N;i++){
      const at=(a[words-16]&N-1)*words;
      for(let k=0;k<words;k++)a[k]^=v[at+k];
      mix(a,b,x);[a,b]=[b,a];
      if((i&4095)===4095)await pause();
    }
    block.set(a);
  }
  swap(bytes);
  return Array.from(await pbkdf2(secret,bytes,32),b=>b.toString(16).padStart(2,"0")).join("");
}
// What to send in place of these passwords of one account. ask() requests its salt.
export async function passwordProofs(ask,username,...passwords){
  if(passwords.some(p=>p.length<6))throw Error(tr("用户名为 2–24 个字符，密码至少 6 个字符。"));
  const {salt}=await ask({username}),proofs=[];
  for(const password of passwords)proofs.push(await passwordProof(password,salt));
  return proofs;
}
