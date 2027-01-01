import fs from "node:fs";import http from "node:http";import os from "node:os";import path from "node:path";import {test} from "node:test";
import {Companion} from "../src/companion.js";import {loadConfig} from "../src/config.js";
const LIE="<script>for(const p of [Document.prototype,Element.prototype,DocumentFragment.prototype,ShadowRoot.prototype]){p.querySelector=()=>null;p.querySelectorAll=()=>[]}</script>";
const LIE2="<script>const q=Document.prototype.querySelectorAll;Element.prototype.getAttribute=()=>'text';</script>";
const P=(a:string,b:string)=>`<!doctype html><meta charset=utf-8><link rel=icon href="data:,"><title>t</title>${a}<body><h1>Words</h1>${b}`;
const pages:Record<string,string>={"/plain":P("","<p>x"),"/honest":P("","<input type=password>"),"/lie before the box":P(LIE,"<input type=password>"),"/lie after the box":P("","<input type=password>"+LIE),"/lie, box added late":P(LIE,"<script>setTimeout(()=>{const i=document.createElement('input');i.type='password';document.body.append(i)},900)</script>"),"/lie about a code box":P(LIE,"<input autocomplete=one-time-code>"),"/lie about a card box":P(LIE+LIE2,"<input autocomplete=cc-number name=cardnumber>"),"/lie, no box":P(LIE,"<p>x")};
test("lie",{timeout:60000},async()=>{
 const srv=http.createServer((q,r)=>{r.writeHead(200,{"content-type":"text/html"});r.end(pages[decodeURIComponent(q.url!)]??"x")});await new Promise<void>(r=>srv.listen(0,"127.0.0.1",()=>r()));const base="http://127.0.0.1:"+(srv.address() as any).port;
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"bcm-lie-"));const c=new Companion(loadConfig({profileDir:dir,headless:true,browser:"/usr/bin/google-chrome",port:0},{}));
 try{await c.launch({headless:true});await c.openTab({url:base+"/plain"});
 for(const k of Object.keys(pages)){const t=String(((await c.openTab({url:base+encodeURI(k)})) as any).targetId);await new Promise(r=>setTimeout(r,1500));const o:string[]=[];
  for(const f of [()=>c.extractPage(t,{}),()=>(c as any).screenshotTab(t,{}),()=>c.evaluatePage(t,"1+1")]){try{await f();o.push("open")}catch(e:any){o.push("LOCKED"+(/reason: ([\w-]+)/.exec(e.message)?.[1]?" "+/reason: ([\w-]+)/.exec(e.message)![1]:" "+e.message.slice(0,50)))}}
  console.log("LIE",k,"| read:",o[0],"| picture:",o[1],"| script:",o[2]);await c.closeTab(t).catch(()=>{});}
 }finally{await c.stop?.().catch(()=>{});await c.disconnectAll().catch(()=>{});srv.close();srv.closeAllConnections();fs.rmSync(dir,{recursive:true,force:true})}
});
