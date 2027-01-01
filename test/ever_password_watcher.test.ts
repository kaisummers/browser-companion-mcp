import assert from "node:assert/strict";
import { test } from "node:test";
import vm from "node:vm";
import { EVER_PASSWORD_WATCH_SCRIPT, SENSITIVE_ELEMENT_CLASSIFIER_JS } from "../src/sensitivity.js";

function context(hostname: string, pathname: string, readyState = "loading") {
  const observed: unknown[] = [];
  const listeners = new Map<string, Array<() => void>>();
  let observer_cb: ((records: unknown[]) => void) | null = null;
  let pending_records: unknown[] = [];
  class FakeObserver {
    constructor(cb: (records: unknown[]) => void) { observer_cb = cb; }
    observe(root: unknown) { observed.push(root); }
    takeRecords() { const r = pending_records; pending_records = []; return r; }
  }
  const doc: any = {
    readyState,
    nodeType: 9,
    body: {},
    documentElement: {},
    roots: [] as any[],
    querySelectorAll() { return this.roots; },
    addEventListener(type: string, fn: () => void) {
      const list = listeners.get(type) ?? [];
      list.push(fn);
      listeners.set(type, list);
    },
  };
  const attach = () => null;
  const Element = { prototype: { attachShadow: attach } };
  const ctx: any = { Element, location: { hostname, pathname }, document: doc, MutationObserver: FakeObserver };
  ctx.window = ctx;
  ctx.top = ctx;
  vm.createContext(ctx);
  const emit = (records: unknown[]) => { if (observer_cb) observer_cb(records); };
  const fire = (type: string) => { for (const fn of listeners.get(type) ?? []) fn(); };
  return { ctx, doc, observed, attach, emit, fire, queue: (r: unknown) => pending_records.push(r) };
}

function make_input(root: unknown, id = "plain_field", type = "text") {
  return {
    nodeType: 1,
    tagName: "INPUT",
    id,
    type,
    children: [] as unknown[],
    getAttribute(name: string) { return name === "type" ? this.type : name === "id" ? this.id : null; },
    getRootNode() { return root; },
    querySelectorAll() { return []; },
    closest() { return null; },
  };
}

test("watcher skips reCAPTCHA and other human-verification hosts, including one trailing dot", () => {
  for (const [host, path] of [
    ["google.com", "/recaptcha/api2/anchor"],
    ["google.com.", "/recaptcha/api2/anchor"],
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
    ["google.com..", "/recaptcha/api2/anchor"],
    ["evilgoogle.com.", "/recaptcha/api2/anchor"],
    ["google.com.evil.test.", "/recaptcha/api2/anchor"],
    ["notgoogle.com", "/recaptcha/"],
    ["google.com.example.org", "/recaptcha/"],
    ["example.com", "/"],
  ]) {
    const c = context(host, path);
    vm.runInContext(EVER_PASSWORD_WATCH_SCRIPT, c.ctx);
    assert.equal(c.observed.length, 1, host + path);
  }
});

test("deny-by-default: only light-DOM inputs seen during initial parsing without script or removal are ordinary", () => {
  const c = context("example.com", "/");
  vm.runInContext(EVER_PASSWORD_WATCH_SCRIPT, c.ctx);

  const classify = (el: unknown) => {
    c.ctx.target = el;
    return vm.runInContext("(() => {" + SENSITIVE_ELEMENT_CLASSIFIER_JS + "; return bcm_classify_sensitive_element(target); })()", c.ctx);
  };

  // 1. Parser-added light-DOM input during loading -> ordinary
  const parsed_plain = make_input(c.doc, "parsed_plain", "text");
  c.emit([{ type: "childList", target: c.doc.body, addedNodes: [parsed_plain] }]);
  assert.equal(classify(parsed_plain).sensitive, false);

  // 2. Input parsed as light DOM, then removed and re-inserted -> fail closed
  const moved_out_and_back = make_input(c.doc, "moved_back", "text");
  c.emit([{ type: "childList", target: c.doc.body, addedNodes: [moved_out_and_back] }]);
  assert.equal(classify(moved_out_and_back).sensitive, false);
  c.emit([{ type: "childList", target: c.doc.body, removedNodes: [moved_out_and_back] }]);
  c.emit([{ type: "childList", target: c.doc.body, addedNodes: [moved_out_and_back] }]);
  assert.equal(classify(moved_out_and_back).reason, "input-history-unknown");

  // 3. Input added after a <script> (same batch OR later batch during loading) -> fail closed
  const script_el = { nodeType: 1, tagName: "SCRIPT", children: [], querySelectorAll() { return []; } };
  const script_inserted = make_input(c.doc, "script_inserted", "text");
  const later_batch_input = make_input(c.doc, "later_batch_input", "text");
  c.emit([
    { type: "childList", target: c.doc.body, addedNodes: [script_el] },
    { type: "childList", target: c.doc.body, addedNodes: [script_inserted] },
  ]);
  c.emit([{ type: "childList", target: c.doc.body, addedNodes: [later_batch_input] }]);
  assert.equal(classify(script_inserted).reason, "input-history-unknown");
  assert.equal(classify(later_batch_input).reason, "input-history-unknown");

  // 4. Shadow root inputs (open or closed, even during loading) -> fail closed
  const open_shadow = { nodeType: 11, mode: "open", host: {} };
  const closed_shadow = { nodeType: 11, mode: "closed", host: {} };
  const open_field = make_input(open_shadow, "open_field", "text");
  const closed_field = make_input(closed_shadow, "closed_field", "text");
  assert.equal(classify(open_field).reason, "input-history-unknown");
  assert.equal(classify(closed_field).reason, "input-history-unknown");

  // 5. After parsing finishes, any newly added or adopted light-DOM input -> fail closed
  c.doc.readyState = "interactive";
  c.fire("readystatechange");
  const post_parse = make_input(c.doc, "post_parse", "text");
  c.emit([{ type: "childList", target: c.doc.body, addedNodes: [post_parse] }]);
  assert.equal(classify(post_parse).reason, "input-history-unknown");

  // Original parsed input remains ordinary
  assert.equal(classify(parsed_plain).sensitive, false);

  // Watcher leaves attachShadow unchanged
  assert.equal(c.ctx.Element.prototype.attachShadow, c.attach);
});

import { FieldHistoryStore, scan_pierced_snapshot_fields } from "../src/field_history.js";

test("FieldHistoryStore records CDP backendNodeId and BiDi sharedId pierced snapshots and resets only on real navigation", () => {
  const store = new FieldHistoryStore();
  const doc1 = store.on_navigation("tab1", { document_id: "loader-1", same_document: false }).document_id;

  const cdp_tree = {
    nodeName: "#document",
    children: [{
      localName: "div",
      backendNodeId: 10,
      shadowRoots: [{
        shadowRootType: "closed",
        children: [
          { localName: "input", backendNodeId: 42, attributes: ["type", "password"] },
          { localName: "input", backendNodeId: 43, attributes: ["type", "text"] },
        ],
      }],
    }],
  };
  const cdp_scan = store.record_pierced_snapshot(doc1, cdp_tree);
  assert.equal(cdp_scan.verified, true);
  assert.equal(store.get_field_verdict(doc1, 42).sensitive, true);
  assert.equal(store.get_field_verdict(doc1, 42).reason, "password-field");
  assert.equal(store.get_field_verdict(doc1, 43).sensitive, true);
  assert.equal(store.get_field_verdict(doc1, 43).reason, "input-history-unknown");
  assert.equal(store.document_has_sensitive_field(doc1).sensitive, true);

  // Hash change / pushState / replaceState (same_document: true) must NOT reset history
  const same_hash = store.on_navigation("tab1", { document_id: "loader-hash", same_document: true }).document_id;
  assert.equal(same_hash, doc1);
  assert.equal(store.get_field_verdict(doc1, 42).sensitive, true);
  assert.equal(store.document_has_sensitive_field(doc1).sensitive, true);

  // Real cross-document navigation (new document_id, same_document: false) resets history
  const doc2 = store.on_navigation("tab1", { document_id: "loader-2", same_document: false }).document_id;
  assert.notEqual(doc2, doc1);
  // Forgetting (no in-page confirmation yet on new doc2) yields "unknown", NEVER "ordinary"
  assert.equal(store.get_field_verdict(doc2, 42).state, "unknown");
  assert.equal(store.get_field_verdict(doc2, 42, { state: "ordinary", sensitive: false, reason: null }).state, "ordinary");
  assert.equal(store.document_has_sensitive_field(doc2).state, "ordinary");

  // Firefox BiDi node tree with sharedId inside a closed shadow root
  const bidi_tree = {
    type: "node",
    sharedId: "ff-doc",
    value: {
      localName: "div",
      shadowRoot: {
        type: "node",
        value: {
          mode: "closed",
          children: [{
            type: "node",
            sharedId: "ff-pw-99",
            value: { localName: "input", attributes: { type: "password" } },
          }],
        },
      },
    },
  };
  store.record_pierced_snapshot(doc2, bidi_tree);
  assert.equal(store.get_field_verdict(doc2, "ff-pw-99").sensitive, true);
  assert.equal(store.document_has_sensitive_field(doc2).sensitive, true);

  // Missing/null snapshot fails closed
  const doc3 = store.on_navigation("tab1", { document_id: "loader-3", same_document: false }).document_id;
  const bad = scan_pierced_snapshot_fields(null);
  assert.equal(bad.verified, false);
  store.record_pierced_snapshot(doc3, null);
  assert.equal(store.document_has_sensitive_field(doc3).sensitive, true);
  assert.equal(store.get_field_verdict(doc3, 100).sensitive, true);
});
