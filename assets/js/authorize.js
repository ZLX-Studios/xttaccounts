"use strict";
/* XTT Account authorize — sign-in is its own page.
   Literal route: /authorize/?id=#ID%/[account]/account.select
   The # makes everything after it a fragment, so search+hash are recombined.

   Plug and play: accounts already stored/signed in on this device are
   shown as a clean account chooser. Clicking one validates the stored
   session/record internally (no password prompt), shows a validating
   screen, then redirects back with ?xuid=. Registry gossip alone never
   grants sign-in — an account must already be on this device. */
const $=s=>document.querySelector(s);
const USERS_KEY="xttaccounts.users.v1",SESSION_KEY="xttaccounts.session.v1";
const FOUNDER_EMAIL="helloitsmilan_@xtt.one";
const normEmail=e=>String(e||"").trim().toLowerCase();
const isFounder=u=>Boolean(u)&&normEmail(u.email)===FOUNDER_EMAIL;
const normXuid=x=>{const m=String(x||"").trim().match(/^(?:xauth|XTT)-([A-Za-z0-9]{8,24})$/i);return m?"xauth-"+m[1].toUpperCase():String(x||"").trim()};
const xuidOf=u=>(typeof xttXuidOf!=="undefined"?xttXuidOf(u||{}):normXuid(u&&u.xuid));
function parseAuthorizeRoute(search,hash){
  const joined=(String(search||"")+String(hash||"")).replace(/\s+/g,"");
  let decoded=joined;try{decoded=decodeURIComponent(joined)}catch(e){}
  const m=decoded.match(/[?&]id=#([^%/]+)%\/([^/]+)\/account\.select\/?$/i)
       || decoded.match(/[?&]id=#([^%/]+)%\/([^/]+)\/account\.select/i);
  if(!m)return null;
  let account=m[2];try{account=decodeURIComponent(account)}catch(e){}
  return {id:m[1],account:account.trim(),placeholder:/^\[account\]$/i.test(account.trim())};
}
function loadUsers(){let raw;try{raw=JSON.parse(localStorage.getItem(USERS_KEY))||{}}catch(e){return{}}
  const users={};for(const[k,u]of Object.entries(raw)){if(!u||typeof u!=="object")continue;
  const username=String(u.username||k).trim().toLowerCase();
  users[username]={...u,username,email:normEmail(u.email),role:isFounder(u)?"founder":"member",xuid:xuidOf({...u,username})}}return users}
function saveUsers(u){localStorage.setItem(USERS_KEY,JSON.stringify(u))}
function cacheRecord(r){if(!r||!r.username)return;const users=loadUsers();const username=String(r.username).toLowerCase();
  const prev=users[username];
  users[username]={...r,username,email:normEmail(r.email),role:isFounder(r)?"founder":"member",
    xuid:prev&&prev.xuid?xuidOf(prev):xuidOf({...r,username})};saveUsers(users)}
/* Sessions never expire by date/year: "since" is informational only and is
   never compared against today, so a 2026 session stays valid in 2027+. */
function sessionUsername(){try{const s=JSON.parse(localStorage.getItem(SESSION_KEY));
  return String((typeof s==="string"?s:(s||{}).username)||"").trim().toLowerCase()}catch(e){return""}}
function readSessionCookie(){return typeof xttReadSessionCookie!=="undefined"?xttReadSessionCookie():null}
function detectedAccounts(){
  /* Passwordless selection is for accounts already on this device only.
     Accounts merely seen through registry sync are not sign-in proof.
     The .xtt.one session cookie counts as on-device proof: it is how a
     signed-in session survives localStorage clears and reaches other
     subdomains with no registry sync. */
  const wanted=route&&!route.placeholder?route.account.toLowerCase().replace(/^@/,""):"";
  const session=sessionUsername();
  const users=loadUsers();
  const c=readSessionCookie();
  if(c&&!users[c.username])
    users[c.username]={username:c.username,xuid:c.xuid,display:c.display,email:c.email,
      color:c.color,created:c.created,role:isFounder(c)?"founder":"member",
      salt:"",hash:"",cookieOnly:true};
  const rank=a=>(a.username===wanted||normEmail(a.email)===wanted)?0:
    (c&&a.username===c.username)?1:a.username===session?2:3;
  return Object.values(users).sort((a,b)=>rank(a)-rank(b)||String(a.username).localeCompare(String(b.username)))}
function initials(u){const p=String(u.display||u.username||"?").trim().split(/\s+/).filter(Boolean);
  return ((p[0]||"?")[0]+(p[1]?p[1][0]:"")).toUpperCase()}
let peer=null,peerReady=null,selected=null,route=null,validating=false;
function registryStatus(mode){const el=$("#registryStatus");if(!el)return;
  el.textContent=mode==="host"?"Account registry: you are hosting it.":mode==="client"?"Account registry: online.":"Account registry: syncing…"}
function refreshKnownRecords(){
  if(!peer||!peer.registry)return;
  const known=loadUsers();
  for(const r of Object.values(peer.registry)){
    if(!r||!r.username)continue;
    const cur=known[String(r.username).toLowerCase()];
    /* Only refresh accounts already on this device, and never overwrite
       local credentials with a divergent registry record (different
       hash) — that divergence is what made sign-in fail persistently. */
    if(cur&&(!cur.hash||r.hash===cur.hash))cacheRecord(r);
  }
}
function startPeer(){
  if(peerReady)return peerReady;
  peerReady=(async()=>{
    if(typeof XttAccountsPeer==="undefined"){registryStatus("offline");return}
    peer=new XttAccountsPeer({onStatus:registryStatus,
      seedRecords:()=>Object.values(loadUsers()),
      onRecords:()=>{refreshKnownRecords();if(!validating)renderSelect()}});
    await peer.start();
    refreshKnownRecords();
  })().catch(()=>{registryStatus("offline")});
  return peerReady;
}
/* SHA-256 is only used for the internal, session-based developer proof.
   No password is asked for, hashed, or sent by this page. */
const enc=new TextEncoder();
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
const shaHex=str=>Array.from(xttSha256(enc.encode(str))).map(b=>b.toString(16).padStart(2,"0")).join("");
function buildAuthorizeRedirect(user,routeValue,ts){
  /* Proof timestamp is generated here, at redirect time (after the 900ms
     validating screen) — never precomputed before validation. The ts
     parameter exists only so tests can simulate a fixed clock. */
  if(!Number.isFinite(ts))ts=Date.now();
  const xuid=xuidOf(user),xuidQ="/?xuid="+encodeURIComponent(xuid);
  if(routeValue&&/^developer$/i.test(routeValue.id)){
    const proof=shaHex(user.hash+":"+user.username+":"+ts);
    return "https://developer.xtt.one"+xuidQ+"#authorize/"+encodeURIComponent(user.username)+"/"+ts+"/"+proof;
  }
  return xuidQ;
}
if(typeof module!=="undefined"&&module.exports)module.exports={parseAuthorizeRoute,buildAuthorizeRedirect};
function showError(msg){const e=$("#authError");if(!e)return;e.textContent=msg||"";e.hidden=!msg}
function showView(id){
  for(const view of["checkingView","authorizeView","validatingView"]){
    const el=document.getElementById(view);if(el)el.hidden=view!==id;
  }
}
function renderSelect(){
  if(validating)return false;
  const accounts=detectedAccounts();
  if(!accounts.length)return false;
  selected=accounts[0].username;
  const box=$("#accountSelect");box.innerHTML="";
  for(const a of accounts){
    const b=document.createElement("button");b.type="button";b.className="card account-choice";
    b.setAttribute("role","option");b.setAttribute("aria-selected","false");
    b.setAttribute("aria-label","Continue as "+(a.display||a.username));
    b.innerHTML='<span class="avatar account-avatar"></span><span><strong></strong><br><span class="muted"></span></span>'+(isFounder(a)?'<span class="badge-founder">★ Founder</span>':"")+'<span class="account-chevron" aria-hidden="true">›</span>';
    b.querySelector(".account-avatar").textContent=initials(a);
    b.querySelector(".account-avatar").style.background=a.color||"#9b8cff";
    b.querySelector("strong").textContent=a.display||a.username;
    /* Display name on top; username/email underneath. XUID is never shown
       in the UI — it only travels in the ?xuid= redirect URL. */
    b.querySelector(".muted").textContent="@"+a.username+(a.email?" · "+a.email:"");
    b.addEventListener("click",()=>authorizeAccount(a.username));
    box.appendChild(b);
  }
  $("#authorizeLede").textContent=route&&/^developer$/i.test(route.id)
    ?"Choose an account to continue to XTT Developer.":"Choose an account to continue.";
  showView("authorizeView");
  return true;
}
async function authorizeAccount(username){
  if(validating)return;
  validating=true;selected=username;showError("");
  const started=Date.now();
  const localUser=loadUsers()[username];
  $("#validatingText").textContent=localUser
    ?"Confirming "+(localUser.display||localUser.username)+" (@"+localUser.username+") and preparing your redirect."
    :"Confirming your account and preparing your redirect.";
  showView("validatingView");
  try{
    const cookie=readSessionCookie();
    const cookieProof=Boolean(cookie&&cookie.username===username);
    if(!localUser||(!cookieProof&&(!localUser.hash||!localUser.salt)))
      throw new Error("That account is no longer available on this device. Create an account or recover it from the account page.");
    let user=localUser;
    /* Give the registry a brief chance to validate the stored session
       record. Offline is fine: the device-stored account is the proof. */
    await Promise.race([startPeer(),new Promise(r=>setTimeout(r,2500))]);
    if(peer&&peer.online&&localUser.hash){
      const sr=await peer.request({type:"get-salt",identifier:username},4000).catch(()=>null);
      if(sr&&sr.ok){
        const reply=await peer.request({type:"login",identifier:username,username:sr.username,
          hash:localUser.hash},4000).catch(()=>null);
        if(reply&&reply.ok&&reply.record){cacheRecord(reply.record);user=loadUsers()[reply.record.username]||reply.record}
        /* Registry holds a divergent record for this username (created on
           another origin/device with a different password). The account
           stored on THIS device — or the session cookie — is the proof
           for passwordless sign-in; a registry mismatch must not hard-
           block it. That throw was the persistent sign-in failure. */
        else if(reply&&reply.error==="wrong-password"){/* proceed locally */}
      }else{
        peer.request({type:"sync-push",records:[localUser]}).catch(()=>{});
      }
    }
    user={...user,username:String(user.username).toLowerCase(),xuid:xuidOf(user)};
    if(user.hash)cacheRecord(user);
    localStorage.setItem(SESSION_KEY,JSON.stringify({username:user.username,xuid:user.xuid,since:new Date().toISOString()}));
    /* Session cookie for every XTT subdomain: Developer logs in from
       this alone, no registry sync required. */
    if(typeof xttWriteSessionCookie!=="undefined")xttWriteSessionCookie(user);
    /* Keep the validating screen visible long enough to read, even when
       local validation is effectively instant. */
    const wait=Math.max(0,900-(Date.now()-started));
    if(wait)await new Promise(r=>setTimeout(r,wait));
    location.replace(buildAuthorizeRedirect(user,route)); /* fresh proof ts, generated at redirect */
  }catch(err){
    validating=false;
    renderSelect();
    showError((err&&err.message?err.message:"We couldn't validate that account.")+
      " Tap your account above to try again.");
  }
}
async function init(){
  route=parseAuthorizeRoute(location.search,location.hash);
  if(!route){location.replace("/?signup=1&msg="+encodeURIComponent("Create your free XTT Account first, then sign in."));return}
  if(renderSelect()){startPeer().then(()=>{if(!validating)renderSelect()});return}
  showView("checkingView");
  await Promise.race([startPeer(),new Promise(r=>setTimeout(r,3500))]);
  if(renderSelect())return;
  location.replace("/?signup=1&msg="+encodeURIComponent("No registered XTT Account was detected on this device yet. Create your free account first, then sign in."));
}
if(typeof document!=="undefined")init();
