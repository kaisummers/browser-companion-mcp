/**
 * AG-CR-115: Per-tab browser emulation controls (location, time zone, language,
 * colour scheme, reduced motion, and offline mode) with clean reset and honest
 * Firefox WebDriver BiDi capability reporting.
 */

export interface LocationOverride {
  latitude: number;
  longitude: number;
  accuracy: number;
}

export type ColorScheme = "dark" | "light" | "no-preference";
export type ReducedMotion = "reduce" | "no-preference";

export interface EmulationState {
  location?: LocationOverride;
  timezone?: string;
  language?: string;
  color_scheme?: ColorScheme;
  reduced_motion?: ReducedMotion;
  offline?: boolean;
  original_user_agent?: string;
  /** Origin whose geolocation permission set_emulation granted for this tab (Chromium only). */
  geo_grant_origin?: string;
}

export interface EmulationInput {
  location?: { latitude: number; longitude: number; accuracy?: number } | null;
  timezone?: string | null;
  language?: string | null;
  color_scheme?: ColorScheme | "system" | null;
  reduced_motion?: ReducedMotion | "system" | null;
  offline?: boolean | null;
  reset?: boolean;
}

export interface EmulationSettingResult {
  status: "applied" | "reset" | "unsupported";
  value?: unknown;
  reason?: string;
}

export interface ActiveEmulationView {
  location?: LocationOverride;
  timezone?: string;
  language?: string;
  color_scheme?: ColorScheme;
  reduced_motion?: ReducedMotion;
  offline?: boolean;
}

export interface EmulationResult {
  targetId: string;
  reset: boolean;
  applied: Record<string, EmulationSettingResult>;
  unsupported: string[];
  active: ActiveEmulationView;
}

export interface EmulationTransport {
  is_bidi: boolean;
  send: (method: string, params?: Record<string, unknown>) => Promise<Record<string, unknown> | undefined>;
  send_browser?: (method: string, params?: Record<string, unknown>) => Promise<Record<string, unknown> | undefined>;
  evaluate_string: (expression: string) => Promise<string | undefined>;
  /** Browser-profile scope so geolocation grants are refcounted per browser. */
  browser_scope?: string;
  geo_grants?: GeoGrantTracker;
  tab_id?: string;
}

const DEFAULT_ACCURACY_METERS = 10;
const MAX_ACCURACY_METERS = 1_000_000;
const MAX_TIMEZONE_LENGTH = 100;
const MAX_LANGUAGE_LENGTH = 35;
const IANA_TIMEZONE_PATTERN = /^[A-Za-z][A-Za-z0-9_+\-/]*$/;
const BCP47_TAG_PATTERN = /^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$/;
const VALID_COLOR_SCHEMES = new Set<string>(["dark", "light", "no-preference", "system"]);
const VALID_REDUCED_MOTIONS = new Set<string>(["reduce", "no-preference", "system"]);

export function validate_location(raw: unknown): LocationOverride | null {
  if (raw === null) return null;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("location must be an object with latitude and longitude, or null to reset.");
  }
  const obj = raw as Record<string, unknown>;
  const lat = obj.latitude;
  const lon = obj.longitude;
  if (typeof lat !== "number" || !Number.isFinite(lat) || lat < -90 || lat > 90) {
    throw new Error("location.latitude must be a finite number between -90 and 90.");
  }
  if (typeof lon !== "number" || !Number.isFinite(lon) || lon < -180 || lon > 180) {
    throw new Error("location.longitude must be a finite number between -180 and 180.");
  }
  let accuracy = DEFAULT_ACCURACY_METERS;
  if (obj.accuracy !== undefined) {
    const acc = obj.accuracy;
    if (typeof acc !== "number" || !Number.isFinite(acc) || acc <= 0 || acc > MAX_ACCURACY_METERS) {
      throw new Error(`location.accuracy must be a positive finite number up to ${MAX_ACCURACY_METERS}.`);
    }
    accuracy = acc;
  }
  return { latitude: lat, longitude: lon, accuracy };
}

export function validate_timezone(raw: unknown): string | null {
  if (raw === null) return null;
  if (typeof raw !== "string") {
    throw new Error("timezone must be an IANA time zone string (for example 'Europe/London'), or null to reset.");
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_TIMEZONE_LENGTH || /\s/.test(trimmed)) {
    throw new Error("timezone must be a non-empty IANA time zone identifier without spaces.");
  }
  // Offset-style zones ("+01:00", "-05:00", "+0100") pass Intl but are rejected by
  // Emulation.setTimezoneOverride, which would otherwise fail after earlier settings applied.
  if (!IANA_TIMEZONE_PATTERN.test(trimmed)) {
    throw new Error(`Invalid IANA time zone: "${trimmed}". Use a named zone such as "Europe/London" or "Etc/GMT+5", not a UTC offset.`);
  }
  let resolved: string;
  try {
    resolved = new Intl.DateTimeFormat("en-US", { timeZone: trimmed }).resolvedOptions().timeZone;
  } catch {
    throw new Error(`Invalid IANA time zone: "${trimmed}".`);
  }
  if (/^[+-]\d/.test(resolved)) {
    throw new Error(`Invalid IANA time zone: "${trimmed}". Use a named zone such as "Europe/London" or "Etc/GMT+5", not a UTC offset.`);
  }
  return trimmed;
}

export function validate_language(raw: unknown): string | null {
  if (raw === null) return null;
  if (typeof raw !== "string") {
    throw new Error("language must be a BCP-47 locale tag (for example 'en-GB' or 'fr-FR'), or null to reset.");
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_LANGUAGE_LENGTH || !BCP47_TAG_PATTERN.test(trimmed)) {
    throw new Error(`Invalid BCP-47 language tag: "${trimmed}". Use a tag such as "en-GB", "fr-FR", or "ja-JP".`);
  }
  try {
    const canonical = Intl.getCanonicalLocales(trimmed);
    if (!canonical.length) throw new Error("empty canonical locale");
    return canonical[0];
  } catch {
    throw new Error(`Invalid BCP-47 language tag: "${trimmed}".`);
  }
}

export function validate_color_scheme(raw: unknown): ColorScheme | null {
  if (raw === null || raw === "system") return null;
  if (typeof raw !== "string" || !VALID_COLOR_SCHEMES.has(raw)) {
    throw new Error('color_scheme must be one of "dark", "light", "no-preference", "system", or null.');
  }
  return raw as ColorScheme;
}

export function validate_reduced_motion(raw: unknown): ReducedMotion | null {
  if (raw === null || raw === "system") return null;
  if (typeof raw !== "string" || !VALID_REDUCED_MOTIONS.has(raw)) {
    throw new Error('reduced_motion must be one of "reduce", "no-preference", "system", or null.');
  }
  return raw as ReducedMotion;
}

export function validate_offline(raw: unknown): boolean {
  if (raw === null) return false;
  if (typeof raw !== "boolean") {
    throw new Error("offline must be a boolean or null.");
  }
  return raw;
}

interface ParsedEmulationInput {
  reset: boolean;
  has_location: boolean;
  location?: LocationOverride | null;
  has_timezone: boolean;
  timezone?: string | null;
  has_language: boolean;
  language?: string | null;
  has_color_scheme: boolean;
  color_scheme?: ColorScheme | null;
  has_reduced_motion: boolean;
  reduced_motion?: ReducedMotion | null;
  has_offline: boolean;
  offline?: boolean;
}

export function parse_emulation_input(input: EmulationInput): ParsedEmulationInput {
  const reset = Boolean(input.reset);
  const has_location = input.location !== undefined;
  const has_timezone = input.timezone !== undefined;
  const has_language = input.language !== undefined;
  const has_color_scheme = input.color_scheme !== undefined;
  const has_reduced_motion = input.reduced_motion !== undefined;
  const has_offline = input.offline !== undefined;

  if (!reset && !has_location && !has_timezone && !has_language && !has_color_scheme && !has_reduced_motion && !has_offline) {
    throw new Error("set_emulation requires at least one setting (location, timezone, language, color_scheme, reduced_motion, offline) or reset: true.");
  }

  return {
    reset,
    has_location,
    location: has_location ? validate_location(input.location) : undefined,
    has_timezone,
    timezone: has_timezone ? validate_timezone(input.timezone) : undefined,
    has_language,
    language: has_language ? validate_language(input.language) : undefined,
    has_color_scheme,
    color_scheme: has_color_scheme ? validate_color_scheme(input.color_scheme) : undefined,
    has_reduced_motion,
    reduced_motion: has_reduced_motion ? validate_reduced_motion(input.reduced_motion) : undefined,
    has_offline,
    offline: has_offline ? validate_offline(input.offline) : undefined,
  };
}

function is_unsupported_response(res: Record<string, unknown> | undefined): { unsupported: boolean; reason?: string } {
  if (res && res.unsupported === true) {
    return { unsupported: true, reason: typeof res.reason === "string" ? res.reason : "Not supported by this browser." };
  }
  return { unsupported: false };
}

function build_media_features(state: EmulationState): Array<{ name: string; value: string }> {
  const features: Array<{ name: string; value: string }> = [];
  if (state.color_scheme) {
    features.push({ name: "prefers-color-scheme", value: state.color_scheme });
  }
  if (state.reduced_motion) {
    features.push({ name: "prefers-reduced-motion", value: state.reduced_motion });
  }
  return features;
}

export function snapshot_active_emulation(state: EmulationState): ActiveEmulationView {
  const active: ActiveEmulationView = {};
  if (state.location) active.location = { ...state.location };
  if (state.timezone) active.timezone = state.timezone;
  if (state.language) active.language = state.language;
  if (state.color_scheme) active.color_scheme = state.color_scheme;
  if (state.reduced_motion) active.reduced_motion = state.reduced_motion;
  if (state.offline) active.offline = true;
  return active;
}

const HTTP_ORIGIN_PATTERN = /^https?:\/\/[^/\s]+$/;

/**
 * Tracks geolocation permissions that set_emulation granted, per browser profile scope,
 * origin, and owned tab, so a grant is restored to "prompt" once no owned tab still
 * emulates location on that origin.
 */
export interface GeoGrantRecord {
  scope: string;
  origin: string;
  tab_ids: string[];
}

export class GeoGrantTracker {
  private readonly grants = new Map<string, Map<string, Set<string>>>();
  /** Called after every change so the companion can persist tracked grants across restarts. */
  on_change?: () => void;

  note_grant(scope: string, tab_id: string, origin: string): void {
    let origins = this.grants.get(scope);
    if (!origins) {
      origins = new Map();
      this.grants.set(scope, origins);
    }
    let tabs = origins.get(origin);
    if (!tabs) {
      tabs = new Set();
      origins.set(origin, tabs);
    }
    tabs.add(tab_id);
    this.on_change?.();
  }

  holds_origin(scope: string, origin: string): boolean {
    return (this.grants.get(scope)?.get(origin)?.size ?? 0) > 0;
  }

  origins_of_tab(scope: string, tab_id: string): string[] {
    const out: string[] = [];
    for (const [origin, tabs] of this.grants.get(scope) ?? []) {
      if (tabs.has(tab_id)) out.push(origin);
    }
    return out;
  }

  tabs_in_scope(scope: string): string[] {
    const tabs = new Set<string>();
    for (const holders of this.grants.get(scope)?.values() ?? []) for (const tab_id of holders) tabs.add(tab_id);
    return Array.from(tabs);
  }

  scopes(): string[] {
    return Array.from(this.grants.keys());
  }

  /** Snapshot of every tracked grant, for persistence. */
  records(): GeoGrantRecord[] {
    const out: GeoGrantRecord[] = [];
    for (const [scope, origins] of this.grants) {
      for (const [origin, tabs] of origins) out.push({ scope, origin, tab_ids: Array.from(tabs) });
    }
    return out;
  }


  /** Drop this tab's hold on origin. Returns true when the origin was ours and no owned tab holds it any more. */
  drop(scope: string, tab_id: string, origin: string): boolean {
    const origins = this.grants.get(scope);
    const tabs = origins?.get(origin);
    if (!origins || !tabs || !tabs.has(tab_id)) return false;
    tabs.delete(tab_id);
    if (tabs.size > 0) {
      // Partial release (1 of N tabs): still a state change, so the persisted grants file must follow it.
      this.on_change?.();
      return false;
    }
    origins.delete(origin);
    if (origins.size === 0) this.grants.delete(scope);
    this.on_change?.();
    return true;
  }
}

function browser_sender(transport: EmulationTransport) {
  return transport.send_browser ?? transport.send;
}

async function restore_geo_prompt(transport: EmulationTransport, origin: string): Promise<void> {
  if (transport.is_bidi) return;
  await browser_sender(transport)("Browser.setPermission", {
    origin,
    permission: { name: "geolocation" },
    setting: "prompt",
  }).catch(() => undefined);
}

async function release_tab_origin(
  transport: EmulationTransport,
  tab_id: string,
  origin: string,
): Promise<void> {
  const tracker = transport.geo_grants;
  if (!tracker) return;
  const scope = transport.browser_scope ?? "";
  if (tracker.drop(scope, tab_id, origin)) await restore_geo_prompt(transport, origin);
}

/** Release every geolocation grant held by one owned tab (tab closed or emulation cleared). */
export async function release_tab_geo_grants(
  transport: EmulationTransport,
  tab_id: string,
): Promise<void> {
  const tracker = transport.geo_grants;
  if (!tracker) return;
  const scope = transport.browser_scope ?? "";
  for (const origin of tracker.origins_of_tab(scope, tab_id)) {
    await release_tab_origin(transport, tab_id, origin);
  }
}

/**
 * Called after a top-level navigation of an owned tab. A grant belongs to the origin it was
 * made for: when the tab leaves that origin the old grant is released (unless another owned
 * tab still emulates location there). Navigation never grants geolocation on the new origin;
 * only an explicit set_emulation call does.
 */
export async function sync_tab_geo_origin(
  transport: EmulationTransport,
  tab_id: string,
  state: EmulationState | undefined,
  url: string | undefined,
): Promise<void> {
  const tracker = transport.geo_grants;
  if (!tracker || transport.is_bidi) return;
  const scope = transport.browser_scope ?? "";
  let origin: string | undefined;
  try {
    const parsed = url ? new URL(url) : undefined;
    if (parsed && (parsed.protocol === "http:" || parsed.protocol === "https:")) origin = parsed.origin;
  } catch {
    origin = undefined;
  }
  for (const held of tracker.origins_of_tab(scope, tab_id)) {
    if (held !== origin) await release_tab_origin(transport, tab_id, held);
  }
  if (state) state.geo_grant_origin = tracker.origins_of_tab(scope, tab_id)[0];
}

async function grant_geo_for_origin(
  transport: EmulationTransport,
  tab_id: string,
  state: EmulationState,
  origin: string,
): Promise<void> {
  if (transport.is_bidi || !HTTP_ORIGIN_PATTERN.test(origin)) return;
  const tracker = transport.geo_grants;
  const scope = transport.browser_scope ?? "";
  // Only grants made by set_emulation are ever restored to "prompt". If the origin was already
  // granted (by the user, or by another owned tab), do not take ownership of that grant unless
  // another owned tab's set_emulation grant is what holds it.
  const already_ours = tracker?.holds_origin(scope, origin) ?? false;
  if (!already_ours) {
    const current = await transport
      .evaluate_string("navigator.permissions.query({ name: 'geolocation' }).then((p) => p.state, () => 'unknown')")
      .catch(() => undefined);
    if (current === "granted") return;
  }
  try {
    await browser_sender(transport)("Browser.grantPermissions", { origin, permissions: ["geolocation"] });
  } catch {
    return;
  }
  tracker?.note_grant(scope, tab_id, origin);
  state.geo_grant_origin = origin;
}

async function apply_location(
  transport: EmulationTransport,
  state: EmulationState,
  value: LocationOverride | null,
): Promise<EmulationSettingResult> {
  if (value === null) {
    const res = await transport.send("Emulation.clearGeolocationOverride", {});
    const check = is_unsupported_response(res);
    if (check.unsupported) return { status: "unsupported", reason: check.reason };
    state.location = undefined;
    await release_tab_geo_grants(transport, tab_id_of(transport));
    state.geo_grant_origin = undefined;
    return { status: "reset" };
  }
  const res = await transport.send("Emulation.setGeolocationOverride", {
    latitude: value.latitude,
    longitude: value.longitude,
    accuracy: value.accuracy,
  });
  const check = is_unsupported_response(res);
  if (check.unsupported) return { status: "unsupported", reason: check.reason };
  state.location = value;
  if (!transport.is_bidi) {
    // Allow navigator.geolocation on the tab's current http(s) origin without blocking on a browser prompt.
    const origin = await transport.evaluate_string("location.origin").catch(() => undefined);
    if (origin && HTTP_ORIGIN_PATTERN.test(origin)) {
      await grant_geo_for_origin(transport, tab_id_of(transport), state, origin);
    }
  }
  return { status: "applied", value };
}

function tab_id_of(transport: EmulationTransport): string {
  return transport.tab_id ?? "";
}

async function apply_timezone(
  transport: EmulationTransport,
  state: EmulationState,
  value: string | null,
): Promise<EmulationSettingResult> {
  const res = await transport.send("Emulation.setTimezoneOverride", {
    timezoneId: value ?? "",
  });
  const check = is_unsupported_response(res);
  if (check.unsupported) return { status: "unsupported", reason: check.reason };
  state.timezone = value ?? undefined;
  return value === null ? { status: "reset" } : { status: "applied", value };
}

async function apply_language(
  transport: EmulationTransport,
  state: EmulationState,
  value: string | null,
): Promise<EmulationSettingResult> {
  if (!transport.is_bidi) {
    // Chromium's Emulation.setLocaleOverride updates Intl.* while setUserAgentOverride updates
    // navigator.language and Accept-Language. Clear an existing locale override first because
    // Chromium rejects setting a second non-empty locale override while one is already active.
    if (value !== null && state.language !== undefined) {
      await transport.send("Emulation.setLocaleOverride", { locale: "" }).catch(() => undefined);
    }
    const res = await transport.send("Emulation.setLocaleOverride", { locale: value ?? "" });
    const check = is_unsupported_response(res);
    if (check.unsupported) return { status: "unsupported", reason: check.reason };

    if (value === null) {
      if (state.original_user_agent !== undefined || state.language !== undefined) {
        await transport.send("Emulation.setUserAgentOverride", {
          userAgent: state.original_user_agent ?? "",
          acceptLanguage: "",
        });
      }
      state.language = undefined;
      return { status: "reset" };
    }

    if (state.original_user_agent === undefined) {
      const ua = await transport.evaluate_string("navigator.userAgent").catch(() => undefined);
      if (ua) state.original_user_agent = ua;
    }
    await transport.send("Emulation.setUserAgentOverride", {
      userAgent: state.original_user_agent ?? "",
      acceptLanguage: value,
    });
    state.language = value;
    return { status: "applied", value };
  }

  // WebDriver BiDi emulation.setLocaleOverride updates both navigator.language and Intl.*.
  const res = await transport.send("Emulation.setLocaleOverride", { locale: value ?? "" });
  const check = is_unsupported_response(res);
  if (check.unsupported) return { status: "unsupported", reason: check.reason };
  state.language = value ?? undefined;
  return value === null ? { status: "reset" } : { status: "applied", value };
}

async function apply_emulated_media(
  transport: EmulationTransport,
  state: EmulationState,
): Promise<{ unsupported: boolean; reason?: string }> {
  const res = await transport.send("Emulation.setEmulatedMedia", {
    features: build_media_features(state),
  });
  return is_unsupported_response(res);
}

async function apply_offline(
  transport: EmulationTransport,
  state: EmulationState,
  offline: boolean,
): Promise<EmulationSettingResult> {
  if (!transport.is_bidi) {
    await transport.send("Network.enable", {}).catch(() => undefined);
  }
  const res = await transport.send("Network.emulateNetworkConditions", {
    offline,
    latency: 0,
    downloadThroughput: -1,
    uploadThroughput: -1,
  });
  const check = is_unsupported_response(res);
  if (check.unsupported) return { status: "unsupported", reason: check.reason };
  state.offline = offline ? true : undefined;
  return offline ? { status: "applied", value: true } : { status: "reset", value: false };
}

async function apply_emulation_steps(
  target_id: string,
  transport: EmulationTransport,
  state: EmulationState,
  input: EmulationInput,
): Promise<EmulationResult> {
  const parsed = parse_emulation_input(input);
  const applied: Record<string, EmulationSettingResult> = {};
  const unsupported_set = new Set<string>();

  const record = (key: string, result: EmulationSettingResult): void => {
    applied[key] = result;
    if (result.status === "unsupported") unsupported_set.add(key);
    else unsupported_set.delete(key);
  };

  if (parsed.reset) {
    const loc_res = await apply_location(transport, state, null);
    if (loc_res.status !== "unsupported") record("location", loc_res);

    const tz_res = await apply_timezone(transport, state, null);
    if (tz_res.status !== "unsupported") record("timezone", tz_res);

    const lang_res = await apply_language(transport, state, null);
    if (lang_res.status !== "unsupported") record("language", lang_res);

    state.color_scheme = undefined;
    state.reduced_motion = undefined;
    const media_res = await apply_emulated_media(transport, state);
    if (!media_res.unsupported) {
      record("color_scheme", { status: "reset" });
      record("reduced_motion", { status: "reset" });
    }

    const net_res = await apply_offline(transport, state, false);
    if (net_res.status !== "unsupported") record("offline", net_res);
  }

  if (parsed.has_location) {
    record("location", await apply_location(transport, state, parsed.location ?? null));
  }

  if (parsed.has_timezone) {
    record("timezone", await apply_timezone(transport, state, parsed.timezone ?? null));
  }

  if (parsed.has_language) {
    record("language", await apply_language(transport, state, parsed.language ?? null));
  }

  if (parsed.has_color_scheme || parsed.has_reduced_motion) {
    const prev_color_scheme = state.color_scheme;
    const prev_reduced_motion = state.reduced_motion;
    if (parsed.has_color_scheme) {
      state.color_scheme = parsed.color_scheme ?? undefined;
    }
    if (parsed.has_reduced_motion) {
      state.reduced_motion = parsed.reduced_motion ?? undefined;
    }
    const media_res = await apply_emulated_media(transport, state);
    if (media_res.unsupported) {
      state.color_scheme = prev_color_scheme;
      state.reduced_motion = prev_reduced_motion;
      if (parsed.has_color_scheme) {
        record("color_scheme", { status: "unsupported", reason: media_res.reason });
      }
      if (parsed.has_reduced_motion) {
        record("reduced_motion", { status: "unsupported", reason: media_res.reason });
      }
    } else {
      if (parsed.has_color_scheme) {
        record(
          "color_scheme",
          state.color_scheme ? { status: "applied", value: state.color_scheme } : { status: "reset" },
        );
      }
      if (parsed.has_reduced_motion) {
        record(
          "reduced_motion",
          state.reduced_motion ? { status: "applied", value: state.reduced_motion } : { status: "reset" },
        );
      }
    }
  }

  if (parsed.has_offline) {
    record("offline", await apply_offline(transport, state, Boolean(parsed.offline)));
  }

  return {
    targetId: target_id,
    reset: parsed.reset,
    applied,
    unsupported: Array.from(unsupported_set),
    active: snapshot_active_emulation(state),
  };
}

function clone_emulation_state(state: EmulationState): EmulationState {
  return {
    ...state,
    location: state.location ? { ...state.location } : undefined,
  };
}

async function restore_previous_emulation(
  transport: EmulationTransport,
  state: EmulationState,
  previous: EmulationState,
  grants_before: string[],
  tab_id: string,
): Promise<void> {
  const ignore = () => undefined;
  if (previous.location) {
    await transport.send("Emulation.setGeolocationOverride", { ...previous.location }).catch(ignore);
  } else {
    await transport.send("Emulation.clearGeolocationOverride", {}).catch(ignore);
  }
  await transport.send("Emulation.setTimezoneOverride", { timezoneId: previous.timezone ?? "" }).catch(ignore);
  if (!transport.is_bidi) {
    await transport.send("Emulation.setLocaleOverride", { locale: "" }).catch(ignore);
  }
  await transport.send("Emulation.setLocaleOverride", { locale: previous.language ?? "" }).catch(ignore);
  if (!transport.is_bidi && (previous.language !== undefined || previous.original_user_agent !== undefined || state.original_user_agent !== undefined)) {
    await transport.send("Emulation.setUserAgentOverride", {
      userAgent: previous.original_user_agent ?? state.original_user_agent ?? "",
      acceptLanguage: previous.language ?? "",
    }).catch(ignore);
  }
  await transport.send("Emulation.setEmulatedMedia", {
    features: build_media_features(previous),
  }).catch(ignore);
  await transport.send("Network.emulateNetworkConditions", {
    offline: Boolean(previous.offline),
    latency: 0,
    downloadThroughput: -1,
    uploadThroughput: -1,
  }).catch(ignore);

  const tracker = transport.geo_grants;
  if (tracker && !transport.is_bidi) {
    const scope = transport.browser_scope ?? "";
    const grants_now = tracker.origins_of_tab(scope, tab_id);
    for (const origin of grants_now) {
      if (!grants_before.includes(origin)) await release_tab_origin(transport, tab_id, origin);
    }
    for (const origin of grants_before) {
      if (!tracker.origins_of_tab(scope, tab_id).includes(origin)) {
        await browser_sender(transport)("Browser.grantPermissions", { origin, permissions: ["geolocation"] }).catch(ignore);
        tracker.note_grant(scope, tab_id, origin);
      }
    }
  }

  for (const key of Object.keys(state) as Array<keyof EmulationState>) delete state[key];
  Object.assign(state, clone_emulation_state(previous));
}

export async function apply_emulation(
  target_id: string,
  transport: EmulationTransport,
  state: EmulationState,
  input: EmulationInput,
): Promise<EmulationResult> {
  // Validate everything before touching the browser, then roll back to the previous
  // emulation state if any override fails partway, so a failed call leaves nothing half-applied.
  parse_emulation_input(input);
  const previous = clone_emulation_state(state);
  const scope = transport.browser_scope ?? "";
  const grants_before = transport.geo_grants?.origins_of_tab(scope, target_id) ?? [];
  try {
    return await apply_emulation_steps(target_id, transport, state, input);
  } catch (err) {
    await restore_previous_emulation(transport, state, previous, grants_before, target_id);
    throw err;
  }
}
