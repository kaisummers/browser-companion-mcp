/**
 * AG-CR-131: Popup consent UI for Browser Companion User Session Bridge.
 * M1: Real extension popup only + ~600ms button-enable delay to prevent clickjacking / accidental clicks.
 * The user must type the 6-digit code shown by the AI; the popup never auto-sends a stored code.
 */

const ACCEPT_BUTTON_ENABLE_DELAY_MS = 600;

function monogram_for_agent(name) {
  const clean = String(name || "AI").trim();
  if (!clean) return "AI";
  const parts = clean.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return clean.slice(0, 2).toUpperCase();
}

function render_tab_picker(tabs) {
  const container = document.getElementById("tab-picker");
  container.textContent = "";
  for (const tab of tabs) {
    if (!tab.grantable) continue;
    const label = document.createElement("label");
    label.className = "row";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.value = String(tab.id);
    cb.checked = Boolean(tab.active);
    const span = document.createElement("span");
    // M1: Show the punycode/ASCII-safe origin (URL.origin) next to the title.
    span.textContent = (tab.origin || "(blocked origin)") + " — " + tab.title.slice(0, 32);
    label.appendChild(cb);
    label.appendChild(span);
    container.appendChild(label);
  }
}

async function init_popup() {
  const state = await chrome.runtime.sendMessage({ action: "get_state" });
  const ver_el = document.getElementById("ext-version");
  if (ver_el) {
    const v = state?.extension_version || (chrome.runtime?.getManifest?.().version ?? "");
    ver_el.textContent = v ? "v" + v : "";
  }
  const warn_el = document.getElementById("version-warning");
  if (warn_el && state?.version_mismatch && state?.host_version) {
    warn_el.textContent = `Version mismatch: extension v${state.extension_version} vs native host v${state.host_version}. Reload the updated extension build.`;
    warn_el.classList.remove("hidden");
  }
  const idle_view = document.getElementById("idle-view");
  const pending_view = document.getElementById("pending-view");
  const active_view = document.getElementById("active-view");
  const monogram_el = document.getElementById("agent-monogram");

  idle_view.classList.add("hidden");
  pending_view.classList.add("hidden");
  active_view.classList.add("hidden");

  if (state.active_session) {
    active_view.classList.remove("hidden");
    monogram_el.textContent = monogram_for_agent(state.active_session.agent_id);
    document.getElementById("active-agent").textContent = state.active_session.agent_id;
    document.getElementById("active-tab-count").textContent = String(state.active_session.tab_ids.length);
    const rem_min = Math.max(0, Math.ceil((state.active_session.expires_at - Date.now()) / 60000));
    document.getElementById("active-expires").textContent = "Expires in ~" + rem_min + " min (origin-locked)";
    document.getElementById("btn-revoke").onclick = async () => {
      await chrome.runtime.sendMessage({ action: "user_revoke_session" });
      await init_popup();
    };
    return;
  }

  if (state.pending_request) {
    const req = state.pending_request;
    pending_view.classList.remove("hidden");
    monogram_el.textContent = monogram_for_agent(req.agent_id);
    document.getElementById("req-agent").textContent = req.agent_id;
    document.getElementById("req-reason").textContent = req.reason || "No reason provided.";
    // M1: Display the bound, punycode-safe origin; the stored code is never shown or auto-sent.
    document.getElementById("req-origin").textContent = req.bound_origin || "(no grantable origin)";
    render_tab_picker(state.tabs || []);

    const scope_radios = document.querySelectorAll('input[name="scope"]');
    const tab_picker = document.getElementById("tab-picker");
    for (const radio of scope_radios) {
      radio.onchange = () => {
        const selected = document.querySelector('input[name="scope"]:checked').value;
        tab_picker.classList.toggle("hidden", selected !== "selected_tabs");
      };
    }

    // M1: Disable Accept button briefly (~600ms) on popup open to prevent accidental/clickjacked clicks.
    const accept_btn = document.getElementById("btn-accept");
    accept_btn.disabled = true;
    setTimeout(() => {
      accept_btn.disabled = false;
    }, ACCEPT_BUTTON_ENABLE_DELAY_MS);

    accept_btn.onclick = async () => {
      if (accept_btn.disabled) return;
      // M1: Require the human to type the 6-digit code shown by the AI.
      const entered_code = String(document.getElementById("code-input").value || "").trim();
      if (!/^\d{6}$/.test(entered_code)) {
        const err_el = document.getElementById("pending-error");
        err_el.textContent = "Type the 6-digit code shown by your AI.";
        err_el.classList.remove("hidden");
        return;
      }
      const scope = document.querySelector('input[name="scope"]:checked').value;
      const ttl_seconds = Number(document.getElementById("ttl-select").value || 900);
      let tab_ids = [];
      if (scope === "selected_tabs") {
        tab_ids = [...tab_picker.querySelectorAll('input[type="checkbox"]:checked')].map((el) => Number(el.value));
      } else {
        const active_tab = (state.tabs || []).find((t) => t.active && t.grantable);
        if (active_tab) tab_ids = [active_tab.id];
      }
      const res = await chrome.runtime.sendMessage({
        action: "user_accept_session",
        request_id: req.request_id,
        confirmation_code: entered_code,
        tab_ids,
        ttl_seconds,
      });
      if (!res || !res.ok) {
        const err_el = document.getElementById("pending-error");
        err_el.textContent = (res && res.error) || "Could not start session.";
        err_el.classList.remove("hidden");
        return;
      }
      await init_popup();
    };

    document.getElementById("btn-deny").onclick = async () => {
      await chrome.runtime.sendMessage({ action: "user_deny_session" });
      await init_popup();
    };
    return;
  }

  idle_view.classList.remove("hidden");
}

void init_popup();
