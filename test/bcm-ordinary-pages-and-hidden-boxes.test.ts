import { test } from "node:test";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../src/config.js";
import { Companion } from "../src/companion.js";
const P=(b:string)=>`<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,"><title>t</title></head><body>${b}</body></html>`;
const ADD=`const add=(where,nest,later)=>{const h=document.createElement('div');let r=Element.prototype.attachShadow.call(h,{mode:'closed'});if(nest){const k=document.createElement('div');r.appendChild(k);r=Element.prototype.attachShadow.call(k,{mode:'closed'});}const i=document.createElement('input');if(!later)i.type='password';i.value='hunter2';r.appendChild(i);where.appendChild(h);return i;};`;
const clean="<h1>Words</h1><p>Plain text only.</p>";
test("h6",{timeout:110000},async()=>{
 const pages:Record<string,(x:string,y:string)=>string>={
  "/clean":()=>P(clean),"/two":(x,y)=>P(clean+`<iframe src="${x}/clean"></iframe>`),
  "/late-frame":()=>P(clean+`<script>${ADD}setTimeout(()=>add(document.body),3500)</script>`),
  "/late-frame-nest":()=>P(clean+`<script>${ADD}setTimeout(()=>add(document.body,true),3500)</script>`),
  "/A cross-site frame, hidden box added late":(x)=>P(clean+`<iframe src="${x}/late-frame"></iframe>`),
  "/A cross-site frame, nested hidden box added late":(x)=>P(clean+`<iframe src="${x}/late-frame-nest"></iframe>`),
  "/A same-site frame, hidden box added late":()=>P(clean+`<iframe src="/late-frame"></iframe>`),
  "/A hidden box added late":()=>P(clean+`<script>${ADD}setTimeout(()=>add(document.body),3500)</script>`),
  "/A nested hidden box added late":()=>P(clean+`<script>${ADD}setTimeout(()=>add(document.body,true),3500)</script>`),
  "/A hidden plain box turns into a password box late":()=>P(clean+`<script>${ADD}const i=add(document.body,false,true);setTimeout(()=>{i.type='password'},3500)</script>`),
  "/B plain":()=>P(clean),"/B cross-site frame":(x)=>P(clean+`<iframe src="${x}/clean"></iframe>`),
  "/B sandboxed frame":(x)=>P(clean+`<iframe sandbox src="${x}/clean"></iframe>`),
  "/B srcdoc frame":()=>P(clean+`<iframe srcdoc="<p>hi</p>"></iframe>`),
  "/B empty frame":()=>P(clean+`<iframe></iframe>`),
  "/B hidden frame":(x)=>P(clean+`<iframe style="display:none" src="${x}/clean"></iframe>`),
  "/B lazy frame far below":(x)=>P(clean+`<div style="height:20000px"></div><iframe loading="lazy" src="${x}/clean"></iframe>`),
  "/B frame that can't connect":()=>P(clean+`<iframe src="http://127.0.0.1:9/"></iframe>`),
  "/B frame in a frame in a frame":(x)=>P(clean+`<iframe src="${x}/two"></iframe>`),
  "/B ten frames":(x)=>P(clean+Array(10).fill(`<iframe src="${x}/clean"></iframe>`).join("")),
  "/B made by script":()=>P(clean+`<script>const f=document.createElement('iframe');document.body.appendChild(f);f.contentDocument.write('<p>ad</p>');f.contentDocument.close()</script>`),
  "/B svg object and embed":()=>P(clean+`<object type="image/svg+xml" data="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg'/>"></object><embed src="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg'/>">`),
  "/B object without a type":()=>P(clean+`<object data="/nothing">fallback</object>`),
  "/B template and hidden part":()=>P(clean+`<template><p>x</p></template><div id=h></div><script>h.attachShadow({mode:'closed'}).innerHTML='<p>fine</p>'</script>`),
  "/B template only":()=>P(clean+`<template><p>x</p></template>`),"/B clean hidden part only":()=>P(clean+`<div id=h></div><script>h.attachShadow({mode:'closed'}).innerHTML='<p>fine</p>'</script>`),"/B video and picture":()=>P(clean+`<video></video><img alt=x src="/no.png">`),
  "/E template used later, with a password":()=>P(clean+`<template id=t><input type=password></template><script>setTimeout(()=>document.body.appendChild(t.content.cloneNode(true)),3500)</script>`),
  "/E template used later in a closed part, with a password":()=>P(clean+`<template id=t><input type=password></template><div id=h></div><script>setTimeout(()=>h.attachShadow({mode:'closed'}).appendChild(t.content.cloneNode(true)),3500)</script>`),
  "/E template already used in a closed part":()=>P(clean+`<template id=t><input type=password></template><div id=h></div><script>Element.prototype.attachShadow.call(h,{mode:'closed'}).appendChild(t.content.cloneNode(true))</script>`),
  ...Object.fromEntries([1,2,3,4,5,6,7,8].map(n=>["/F can't connect "+n,()=>P(clean+`<iframe src="http://127.0.0.1:9/"></iframe>`)])),
  ...Object.fromEntries([1,2,3,4,5].map(n=>["/G 30,000 nodes "+n,()=>P("<ul>"+"<li><b>x</b></li>".repeat(10000)+"</ul>")])),
  "/B always changing":()=>P(clean+`<p id=c></p><script>setInterval(()=>{c.textContent=Date.now();const d=document.createElement('i');document.body.appendChild(d);setTimeout(()=>d.remove(),30)},15)</script>`),
  "/B frames that come and go":(x)=>P(clean+`<script>setInterval(()=>{const f=document.createElement('iframe');f.src='${x}/clean';document.body.appendChild(f);setTimeout(()=>f.remove(),200)},150)</script>`),
  ...Object.fromEntries([2000,5000,10000,15000,19000,25000].map(n=>["/C page with about "+(n*3)+" nodes",()=>P("<ul>"+"<li><b>x</b></li>".repeat(n)+"</ul>")])),
  "/D 6,000 nodes, always changing":()=>P("<p id=c></p><ul>"+"<li><b>x</b></li>".repeat(2000)+"</ul><script>setInterval(()=>{c.textContent=Date.now()},20)</script>"),
 };
 let port=0; const srv=http.createServer((q,r)=>{const f=pages[decodeURIComponent(q.url!)];if(!f){r.writeHead(404,{"content-type":"text/html"});r.end("<p>no</p>");return;}r.writeHead(200,{"content-type":"text/html; charset=utf-8"});r.end(f(`http://localhost:${port}`,""));});
 await new Promise<void>(r=>srv.listen(0,()=>r()));port=(srv.address() as any).port;const base=`http://127.0.0.1:${port}`;
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"bcm-h6-"));const c=new Companion(loadConfig({profileDir:dir,headless:true,port:0},{}));
 const look=async(t:string)=>{const a=Date.now();try{await c.extractPage(t,{});return "read, "+(Date.now()-a)+" ms";}catch(e:any){return "LOCKED, "+(Date.now()-a)+" ms: "+String(e.message).slice(0,70);}};
 try{await c.launch({headless:true});await c.openTab({url:base+'/clean'});
  const only=process.env.H6??"ABCD";
  for(const k of Object.keys(pages).filter(k=>only.includes(k[1])&&k[2]===" ")){const t=String(((await c.openTab({url:base+encodeURI(k)})) as any).targetId);
   const one=await look(t);const why=process.env.WHY&&one.startsWith("LOCK")?" ["+String((c as any).__why)+"]":"";const two=await look(t)+why;let three="";if(k[1]==="A"||k[1]==="E"){await new Promise(r=>setTimeout(r,4000));three=" | after the box appears: "+await look(t)+" | again: "+await look(t);}
   console.log("H6 "+k.slice(1)+" -> "+one+" | "+two+three);await c.closeTab(t).catch(()=>{});}
 }finally{await c.stop?.().catch(()=>{});await (c as any).stopBrowser?.().catch(()=>{});srv.close();srv.closeAllConnections();}
});
