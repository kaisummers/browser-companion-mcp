// Test-only loader. Adds test setters in memory; neither the setters nor this loader ship in the package.
export async function load(
  url: string,
  context: unknown,
  next_load: (url: string, context: unknown) => Promise<{ source?: string | ArrayBuffer | Uint8Array | null; format?: string | null }>,
): Promise<unknown> {
  const result = await next_load(url, context);
  if (!url.startsWith("file:") || !new URL(url).pathname.endsWith("/dist/src/browser_launch_identity.js") || result.source == null) {
    return result;
  }
  let source = typeof result.source === "string" ? result.source : Buffer.from(result.source instanceof ArrayBuffer ? new Uint8Array(result.source) : result.source).toString("utf8");
  if (source.includes("export function stub_launch_identity_gate_for_tests")) return result;
  if (!source.includes("let writable_opt_in_for_tests = false;") || !source.includes("let launch_identity_gate_stubbed = false;")) {
    throw new Error("Test loader could not find the launch identity flags in " + url);
  }
  const temp_check = "function is_temp_profile(profile_dir) {";
  if (!source.includes(temp_check)) throw new Error("Test loader could not find the profile check in " + url);
  source = "let persistent_profile_for_tests;" + String.fromCharCode(10) + source.replace(
    temp_check,
    temp_check + " if (persistent_profile_for_tests !== undefined && profile_dir === persistent_profile_for_tests) return false;",
  );
  return {
    ...result,
    source: source + [
      "export function set_persistent_profile_for_tests(profile) { persistent_profile_for_tests = profile; }",
      "",
      "export function enable_writable_browser_opt_in_for_tests() { writable_opt_in_for_tests = true; }",
      "export function stub_launch_identity_gate_for_tests() { launch_identity_gate_stubbed = true; }",
      "",
    ].join(String.fromCharCode(10)),
  };
}
