import assert from "node:assert/strict";
import { test } from "node:test";
import vm from "node:vm";
import { EVER_PASSWORD_WATCH_SCRIPT, SENSITIVE_ELEMENT_CLASSIFIER_JS } from "../src/sensitivity.js";

function context(hostname: string, pathname: string, readyState = "loading") {
  const observed: unknown[] = [];
  class FakeObserver {
    observe(root: unknown) { observed.push(root); }
  }
  const doc: any = {
    readyState,
    nodeType: 9,
    body: {},
    documentElement: {},
    roots: [] as any[],
    querySelectorAll() { return this.roots; },
    addEventListener() {},
  };
  const attach = () => null;
  const Element = { prototype: { attachShadow: attach } };
  const ctx: any = { Element, location: { hostname, pathname }, document: doc, MutationObserver: FakeObserver };
  ctx.window = ctx;
  ctx.top = ctx;
  vm.createContext(ctx);
  return { ctx, doc, observed, attach };
}

function shadow(mode: "open" | "closed" = "open") {
  const root: any = { nodeType: 11, mode, host: {}, nodes: [] as any[], querySelectorAll() { return this.nodes; } };
  const field: any = {
    nodeType: 1,
    tagName: "INPUT",
    id: "plain_field",
    type: "text",
    getAttribute(name: string) { return name === "type" ? this.type : null; },
    getRootNode() { return root; },
    closest() { return null; },
  };
  root.nodes.push(field);
  const host: any = { nodeType: 1, shadowRoot: mode === "open" ? root : null, getAttribute() { return null; } };
  return { root, field, host };
}

test("watcher skips reCAPTCHA and other human-verification hosts, including one trailing dot", () => {
  for (const [host, path] of [
    ["google.com", "/recaptcha/api2/anchor"],
    ["www.google.com", "/recaptcha/api2/anchor"],
    ["www.google.com.", "/recaptcha/api2/anchor"],
    ["challenges.cloudflare.com.", "/"],
    ["recaptcha.net", "/recaptcha/api.js"],
  ]) {
    const c = context(host, path);
    vm.runInContext(EVER_PASSWORD_WATCH_SCRIPT, c.ctx);
    assert.equal(c.observed.length, 0, host + path);
    assert.equal(c.ctx[Symbol.for("bcm.ever_password_isolated_state")], undefined, host + path);
  }
  for (const [host, path] of [
    ["www.google.com", "/search"],
    ["notgoogle.com", "/recaptcha/"],
    ["google.com.example.org", "/recaptcha/"],
    ["example.com", "/"],
  ]) {
    const c = context(host, path);
    vm.runInContext(EVER_PASSWORD_WATCH_SCRIPT, c.ctx);
    assert.equal(c.observed.length, 1, host + path);
  }
});

test("classifier fails closed for closed and late shadow roots, not for roots observed from the start", () => {
  const c = context("example.com", "/");
  const early = shadow("open");
  c.doc.roots.push(early.host);
  vm.runInContext(EVER_PASSWORD_WATCH_SCRIPT, c.ctx);
  c.doc.readyState = "complete";
  const late = shadow("open");
  const closed = shadow("closed");
  c.doc.roots.push(late.host, closed.host);
  const classify = (el: unknown) => {
    c.ctx.target = el;
    return vm.runInContext("(() => {" + SENSITIVE_ELEMENT_CLASSIFIER_JS + "; return bcm_classify_sensitive_element(target); })()", c.ctx);
  };
  assert.equal(classify(early.field).sensitive, false);
  assert.equal(classify(late.field).reason, "shadow-history-unknown");
  assert.equal(classify(late.field).reason, "shadow-history-unknown", "a later rescan must not make unknown history known");
  assert.equal(classify(closed.field).reason, "shadow-history-unknown");
  // The separate privacy watcher has its own main-world hook; this watcher must leave attachShadow unchanged.
  assert.equal(c.ctx.Element.prototype.attachShadow, c.attach);
});
