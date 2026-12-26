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
}

const DEFAULT_ACCURACY_METERS = 10;
const MAX_ACCURACY_METERS = 1_000_000;
const MAX_TIMEZONE_LENGTH = 100;
const MAX_LANGUAGE_LENGTH = 35;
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
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: trimmed });
  } catch {
    throw new Error(`Invalid IANA time zone: "${trimmed}".`);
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
    return { status: "reset" };
  }
  const res = await transport.send("Emulation.setGeolocationOverride", {
    latitude: value.latitude,
    longitude: value.longitude,
    accuracy: value.accuracy,
  });
  const check = is_unsupported_response(res);
  if (check.unsupported) return { status: "unsupported", reason: check.reason };
  if (!transport.is_bidi) {
    // Allow navigator.geolocation on the tab's current http(s) origin without blocking on a browser prompt.
    const origin = await transport.evaluate_string("location.origin").catch(() => undefined);
    if (origin && /^https?:\/\//.test(origin)) {
      await (transport.send_browser ?? transport.send)("Browser.grantPermissions", { origin, permissions: ["geolocation"] }).catch(() => undefined);
    }
  }
  state.location = value;
  return { status: "applied", value };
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

export async function apply_emulation(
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
