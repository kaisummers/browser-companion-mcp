import { test } from "node:test";
import assert from "node:assert/strict";
import { sanitizeUrl, sanitizeText, consoleArgsText } from "../src/observe.js";

test("sanitizeUrl redacts credentials and secret-looking query params", () => {
  assert.equal(sanitizeUrl("https://u:p@example.com/a?access_token=abc&x=1"), "https://example.com/a?access_token=%5Bredacted%5D&x=1");
  assert.equal(sanitizeUrl("https://example.com/#access_token=abc"), "https://example.com/#[redacted]");
  assert.equal(sanitizeUrl("not a url?token=x"), "not a url");
});

test("sanitizeText redacts bearer tokens, key=value secrets and JWTs", () => {
  assert.ok(!sanitizeText("Authorization: Bearer abc.def").includes("abc.def"));
  assert.equal(sanitizeText("token=abc123secret"), "token=[redacted]");
  assert.ok(!sanitizeText("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123").includes("eyJzdWIi"));
  assert.ok(!sanitizeText("GET https://x.test/?api_key=zzz done").includes("zzz"));
});

test("consoleArgsText joins values and descriptions", () => {
  assert.equal(consoleArgsText([{ value: "a" }, { value: 2 }, { description: "Object" }]), "a 2 Object");
});
