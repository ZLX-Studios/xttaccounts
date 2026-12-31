"use strict";
/* XTT Account authorize — sign-in is its own page.
   Literal route: /authorize/?id=#ID%/[account]/account.select
   The # makes everything after it a fragment, so search+hash are recombined.
   Only shown when a registered account is detected on this device/registry;
   otherwise the visitor is sent to sign up. */
const $=s=>document.querySelector(s);
const USERS_KEY="xttaccounts.users.v1",SESSION_KEY="xttaccounts.session.v1",ITERATIONS=120000;
const FOUNDER_EMAIL="helloitsmilan_@xtt.one";
const normEmail=e=>String(e||"").trim().toLowerCase();
const isFounder=u=>Boolean(u)&&normEmail(u.email)===FOUNDER_EMAIL;
const xuidOf=u=>(typeof xttXuidOf!=="undefined"?xttXuidOf(u||{}):String((u&&u.xuid)||"").toUpperCase());
function parseAuthorizeRoute(search,hash){
  const raw=String(search||"")+" "+String(hash||"");
  const joined=(String(search||"")+String(hash||"")).replace(/\s+/g,"");
  let decoded=joined;try{decoded=decodeURIComponent(joined)}catch(e){}
  const m=decoded.match(/[?&]id=#([^%/]+)%\/([^/]+)\/account\.select\/?$/i)
       || decoded.match(/[?&]id=#([^%/]+)%\/([^/]+)\/account\.select/i);
  if(!m)return null;
  let account=m[2];try{account=decodeURIComponent(account)}catch(e){}
  return {id:m[1],account:account.trim(),placeholder:/^\[account\]$/i.test(account.trim())};
}
if(typeof module!=="undefined"&&module.exports)module.exports={parseAuthorizeRoute};
function loadUsers(){let raw;try{raw=JSON.parse(localStorage.getItem(USERS_KEY))||{}}catch(e){return{}}
  const users={};for(const[k,u]of Object.entries(raw)){if(!u||typeof u!=="object")continue;
  const username=String(u.username||k).trim().toLowerCase();
  users[username]={...u,username,email:normEmail(u.email),role:isFounder(u)?"founder":"member",xuid:xuidOf({...u,username})}}return users}
function saveUsers(u){localStorage.setItem(USERS_KEY,JSON.stringify(u))}
function cacheRecord(r){if(!r||!r.username)return;const users=loadUsers();const username=String(r.username).toLowerCase();
  const prev=users[username];
  users[username]={...r,username,email:normEmail(r.email),role:isFounder(r)?"founder":"member",
    xuid:prev&&prev.xuid?prev.xuid:xuidOf({...r,username})};saveUsers(users)}
function detectedAccounts(){
  const map=new Map();
  for(const u of Object.values(loadUsers()))map.set(u.username,u);
  if(peer&&peer.registry)for(const r of Object.values(peer.registry))if(r&&r.username&&!map.has(r.username))map.set(r.username,r);
  return [...map.values()].sort((a,b)=>String(a.username).localeCompare(String(b.username)))}
function initials(u){const p=String(u.display||u.username||"?").trim().split(/\s+/).filter(Boolean);
  return ((p[0]||"?")[0]+(p[1]?p[1][0]:"")).toUpperCase()}
let peer=null,selected=null,route=null;
function registryStatus(mode){const el=$("#registryStatus");if(!el)return;
  el.textContent=mode==="host"?"Account registry: you are hosting it.":mode==="client"?"Account registry: online.":"Account registry: syncing…"}
async function startPeer(){
  if(typeof XttAccountsPeer==="undefined"){registryStatus("offline");return}
  peer=new XttAccountsPeer({onStatus:registryStatus,
    seedRecords:()=>Object.values(loadUsers()),
    onRecords:()=>{for(const r of Object.values(peer.registry||{}))cacheRecord(r);renderSelect()}});
  await peer.start();
  for(const r of Object.values(peer.registry||{}))cacheRecord(r);
}
const enc = new TextEncoder();
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
/* Pure-JS PBKDF2-HMAC-SHA-256 fallback for insecure contexts (Safari on HTTP),
   where crypto.subtle is unavailable. Produces identical output to WebCrypto
   so accounts created either way verify either way. Signup never blocks. */
function xttSha256(bytes){
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  let h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const rr=(x,n)=>(x>>>n)|(x<<(32-n));
  const len=bytes.length,total=((len+9+63)>>6)<<6,msg=new Uint8Array(total);
  msg.set(bytes);msg[len]=0x80;
  const dv=new DataView(msg.buffer);dv.setUint32(total-4,len*8);
  const w=new Uint32Array(64);
  for(let off=0;off<total;off+=64){
    for(let i=0;i<16;i++)w[i]=dv.getUint32(off+i*4);
    for(let i=16;i<64;i++){const s0=rr(w[i-15],7)^rr(w[i-15],18)^(w[i-15]>>>3),s1=rr(w[i-2],17)^rr(w[i-2],19)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0}
    let[a,b,c,d,e,f,g,hh]=h;
    for(let i=0;i<64;i++){
      const S1=rr(e,6)^rr(e,11)^rr(e,25),ch=(e&f)^(~e&g),t1=(hh+S1+ch+K[i]+w[i])>>>0;
      const S0=rr(a,2)^rr(a,13)^rr(a,22),maj=(a&b)^(a&c)^(b&c),t2=(S0+maj)>>>0;
      hh=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
    }
    h=[(h[0]+a)>>>0,(h[1]+b)>>>0,(h[2]+c)>>>0,(h[3]+d)>>>0,(h[4]+e)>>>0,(h[5]+f)>>>0,(h[6]+g)>>>0,(h[7]+hh)>>>0];
  }
  const out=new Uint8Array(32),od=new DataView(out.buffer);
  h.forEach((v,i)=>od.setUint32(i*4,v));return out;
}
async function xttPbkdf2(passwordBytes,saltBytes,iterations){
  let key=passwordBytes.length>64?xttSha256(passwordBytes):passwordBytes;
  const ipad=new Uint8Array(64),opad=new Uint8Array(64);
  for(let i=0;i<64;i++){const k=i<key.length?key[i]:0;ipad[i]=k^0x36;opad[i]=k^0x5c}
  const hmac=(data)=>{const inner=new Uint8Array(64+data.length);inner.set(ipad);inner.set(data,64);
    const ih=xttSha256(inner);const outer=new Uint8Array(96);outer.set(opad);outer.set(ih,64);return xttSha256(outer)};
  const first=new Uint8Array(saltBytes.length+4);first.set(saltBytes);first[saltBytes.length+3]=1;
  let u=hmac(first);const out=new Uint8Array(u);
  for(let i=1;i<iterations;i++){u=hmac(u);for(let j=0;j<32;j++)out[j]^=u[j];if(i%4000===0)await new Promise(r=>setTimeout(r,0))}
  return out;
}
function xttRandomBytes(n){
  const b=new Uint8Array(n);
  try{if(window.crypto&&crypto.getRandomValues)return crypto.getRandomValues(b)}catch(e){}
  for(let i=0;i<n;i++)b[i]=Math.floor(Math.random()*256);
  return b;
}
async function hashPassword(password, saltB64) {
  if (!(window.crypto && crypto.subtle)) return toB64(await xttPbkdf2(enc.encode(password), fromB64(saltB64), ITERATIONS));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: fromB64(saltB64), iterations: ITERATIONS }, key, 256);
  return toB64(bits);
}

const shaHex=str=>Array.from(xttSha256(enc.encode(str))).map(b=>b.toString(16).padStart(2,"0")).join("");
function showError(msg){const e=$("#authError");e.textContent=msg||"";e.hidden=!msg}
function renderSelect(){
  const accounts=detectedAccounts();
  if(!accounts.length)return false;
  if(!selected||!accounts.some(a=>a.username===selected)){
    const wanted=route&&!route.placeholder?route.account.toLowerCase().replace(/^@/,""):"";
    const hit=accounts.find(a=>a.username===wanted||normEmail(a.email)===wanted);
    let session=null;try{session=(JSON.parse(localStorage.getItem(SESSION_KEY))||{}).username}catch(e){}
    selected=(hit||accounts.find(a=>a.username===session)||accounts[0]).username;
  }
  const box=$("#accountSelect");box.innerHTML="";
  for(const a of accounts){
    const b=document.createElement("button");b.type="button";b.className="card account-choice"+(a.username===selected?" selected":"");
    b.setAttribute("role","option");b.setAttribute("aria-selected",String(a.username===selected));
    b.innerHTML='<span class="avatar account-avatar"></span><span><strong></strong><br><span class="muted"></span></span>'+(isFounder(a)?'<span class="badge-founder">★ Founder</span>':"");
    b.querySelector(".account-avatar").textContent=initials(a);
    b.querySelector(".account-avatar").style.background=a.color||"#9b8cff";
    b.querySelector("strong").textContent=a.display||a.username;
    b.querySelector(".muted").textContent="@"+a.username+(a.email?" · "+a.email:"")+" · "+xuidOf(a);
    b.addEventListener("click",()=>{selected=a.username;renderSelect();$("#authPass").focus()});
    box.appendChild(b);
  }
  $("#authorizeLede").textContent=route&&/^developer$/i.test(route.id)
    ?"Sign in to continue to XTT Developer.":"Sign in with your XTT Account to continue.";
  $("#checkingView").hidden=true;$("#authorizeView").hidden=false;
  return true;
}
async function init(){
  route=parseAuthorizeRoute(location.search,location.hash);
  if(!route){location.replace("/?signup=1&msg="+encodeURIComponent("Create your free XTT Account first, then sign in."));return}
  if(renderSelect()){startPeer().then(renderSelect);return}
  await Promise.race([startPeer(),new Promise(r=>setTimeout(r,3500))]);
  if(renderSelect())return;
  location.replace("/?signup=1&msg="+encodeURIComponent("No registered XTT Account was detected on this device yet. Create your free account first, then sign in."));
}
$("#authorizeForm").addEventListener("submit",async e=>{
  e.preventDefault();showError("");
  const btn=$("#authBtn");btn.disabled=true;btn.textContent="Authorizing…";
  try{
    const pass=$("#authPass").value;let user=null;
    if(peer&&peer.online){
      const sr=await peer.request({type:"get-salt",identifier:selected}).catch(()=>null);
      if(sr&&sr.ok){
        const reply=await peer.request({type:"login",identifier:selected,username:sr.username,
          hash:await hashPassword(pass,sr.salt)}).catch(()=>null);
        if(reply&&reply.ok){cacheRecord(reply.record);user=loadUsers()[reply.record.username]}
        else if(reply&&reply.error==="wrong-password")return showError("Wrong password for that account.");
      }
    }
    if(!user){
      user=loadUsers()[selected]||detectedAccounts().find(a=>a.username===selected);
      if(!user)return showError("That account is no longer detected. Create an account or recover it from the account page.");
      if(await hashPassword(pass,user.salt)!==user.hash)return showError("Wrong password for that account.");
      cacheRecord(user);
      if(peer&&peer.online)peer.request({type:"sync-push",records:[user]}).catch(()=>{});
    }
    user={...user,xuid:xuidOf(user)};cacheRecord(user);
    localStorage.setItem(SESSION_KEY,JSON.stringify({username:user.username,xuid:user.xuid,since:new Date().toISOString()}));
    /* Redirect back with the XUID at the end of the target URL: /?xuid=XTT-… */
    const xuidQ="/?xuid="+encodeURIComponent(user.xuid);
    if(route&&/^developer$/i.test(route.id)){
      const ts=Date.now(),proof=shaHex(user.hash+":"+user.username+":"+ts);
      location.replace("https://developer.xtt.one"+xuidQ+"#authorize/"+encodeURIComponent(user.username)+"/"+ts+"/"+proof);
    }else location.replace(xuidQ);
  }finally{btn.disabled=false;btn.textContent="Authorize"}
});
init();
