import { test } from "node:test";
import assert from "node:assert/strict";
import { inspect_privacy_snapshot, scan_privacy_snapshot } from "../src/privacy.js";

/** The browser sends a template's content as one part that counts its children but doesn't include them. */
const template = (attributes: string[] = []) => ({
  nodeType: 1, localName: "template", childNodeCount: 0, attributes,
  templateContent: { nodeType: 11, nodeName: "#document-fragment", childNodeCount: 1 },
});
const page = (...children: unknown[]) => ({ nodeType: 9, childNodeCount: children.length, children });

test("a page with an ordinary template is clean", () => {
  assert.equal(scan_privacy_snapshot(page(template())), "clean");
  assert.equal(inspect_privacy_snapshot(page(template())).status, "clean");
});

test("anything else that is missing still locks, and so does a hidden part waiting inside a template", () => {
  const cut_short = { nodeType: 1, localName: "div", childNodeCount: 2, children: [] };
  assert.equal(scan_privacy_snapshot(page(template(), cut_short)), "unverified");
  assert.equal(inspect_privacy_snapshot(page(template(), cut_short)).status, "unverified");
  assert.equal(scan_privacy_snapshot(page({ nodeType: 11, childNodeCount: 1 })), "unverified");
  assert.equal(scan_privacy_snapshot(page(template(["shadowrootmode", "closed"]))), "sensitive");
  const password = { nodeType: 1, localName: "input", childNodeCount: 0, attributes: ["type", "password"] };
  assert.equal(scan_privacy_snapshot(page(template(), password)), "sensitive");
});
