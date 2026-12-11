// SPDX-License-Identifier: Apache-2.0
const base=location.pathname.replace(/[^/]*$/,""), $=id=>document.getElementById(id);
const root=document.documentElement, saved=localStorage.getItem('theme'); if(saved) root.dataset.theme=saved;
$('theme').onclick=()=>{const n=(root.dataset.theme||(matchMedia('(prefers-color-scheme: dark)').matches?'night':'day'))==='night'?'day':'night';root.dataset.theme=n;localStorage.setItem('theme',n)};
let st={};
async function load(){try{const r=await fetch(base+'api/status',{cache:'no-store'});st=await r.json();render()}catch(e){$('state').textContent='Unavailable'}}
function render(){
 const un=st.state==='unpaired';$('pairbox').hidden=!un;document.querySelectorAll('.ctl').forEach(e=>e.hidden=un);
 const c=st.state==='connected';$('state').textContent=c?'Connected':un?'Not paired':(st.state||'').replace(/^./,x=>x.toUpperCase());
 $('detail').textContent=c?((st.config&&st.config.name)||'')+' · '+((st.config&&st.config.ipv4)||'')+' · '+(st.transport||''):(st.error||'');
 const exitOn=st.net&&st.net.exit!=='off', ksOn=st.net&&st.net.kill_switch==='on';
 set('conn',st.state!=='disconnected',st.state==='disconnected'?'Connect':'Disconnect');set('exit',exitOn,exitOn?'On':'Off');set('ks',ksOn,ksOn?'On':'Off');
 $('exit').title=(st.net&&st.net.exit)||'';}
function set(id,on,label){$(id).textContent=label;$(id).className=on?'on':''}
async function cmd(c){$('err').textContent='';const r=await fetch(base+'api/cmd',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({cmd:c})});if(!r.ok)$('err').textContent=await r.text();load()}
$('conn').onclick=()=>cmd(st.state==='disconnected'?'connect':'disconnect');
$('exit').onclick=()=>cmd('exit '+((st.net&&st.net.exit!=='off')?'off':'on'));
$('ks').onclick=()=>cmd('killswitch '+((st.net&&st.net.kill_switch==='on')?'off':'on'));
load();setInterval(load,3000);
$('pairbox').onsubmit=async e=>{e.preventDefault();$('err').textContent='';$('pairbtn').disabled=true;
 const r=await fetch(base+'api/pair',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({server:$('srv').value,code:$('code').value})});
 $('pairbtn').disabled=false;if(!r.ok)$('err').textContent=await r.text();else $('code').value='';load()};
