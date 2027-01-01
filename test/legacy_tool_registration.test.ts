// AG-CR-111: only server.registerTool() is tracked by the tool-group filter.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

function list_source_files(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full_path = path.join(dir, entry.name);
    return entry.isDirectory() ? list_source_files(full_path) : [full_path];
  });
}

function find_legacy_tool_access(file: string, source: string): string[] {
  const parsed = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const found: string[] = [];
  const report = (node: ts.Node) => {
    const { line } = parsed.getLineAndCharacterOfPosition(node.getStart(parsed));
    found.push(`${path.relative(ROOT, file).split(path.sep).join("/")}:${line + 1}`);
  };
  const visit = (node: ts.Node): void => {
    if (ts.isPropertyAccessExpression(node) && node.name.text === "tool") report(node);
    else if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression) && node.argumentExpression.text === "tool") report(node);
    else if (ts.isBindingElement(node)) {
      const name = node.propertyName ?? node.name;
      if ((ts.isIdentifier(name) || ts.isStringLiteral(name)) && name.text === "tool") report(node);
    }
    ts.forEachChild(node, visit);
  };
  visit(parsed);
  return found;
}

test("no source file uses the legacy server.tool() API; use the tracked server.registerTool()", () => {
  const files = list_source_files(path.join(ROOT, "src")).filter((file) => /\.[cm]?[jt]sx?$/.test(file));
  assert.ok(files.some((file) => file === path.join(ROOT, "src", "server.ts")), "src/server.ts was not found");
  const found = files.flatMap((file) => find_legacy_tool_access(file, fs.readFileSync(file, "utf8")));
  assert.deepEqual(found, [], "legacy tool registration skips tool-group tracking; use server.registerTool()");
});

test("legacy tool registration check detects direct, optional, bracket and destructured access", () => {
  const file = path.join(ROOT, "src", "example.ts");
  const source = [
    'server.tool("a", {}, () => {});',
    'server?.tool("b", {}, () => {});',
    "server\n  .tool('c', {}, () => {});",
    'server["tool"]("d", {}, () => {});',
    "const { tool } = server;",
    'server.registerTool("e", {}, () => {});',
    '// server.tool("comment")',
  ].join("\n");
  assert.deepEqual(find_legacy_tool_access(file, source), [
    "src/example.ts:1",
    "src/example.ts:2",
    "src/example.ts:3",
    "src/example.ts:5",
    "src/example.ts:6",
  ]);
});
