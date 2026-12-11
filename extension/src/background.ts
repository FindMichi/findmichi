// SPDX-License-Identifier: Apache-2.0
// FindMichi service worker: routes browser traffic through the user's own HTTPS proxy and
// answers its 407 challenge with per-device credentials. No default server, no third parties.

interface Cfg { username: string; password: string; deviceName: string; proxy: { host: string; port: number }; bypass: string[] }
interface State { server?: string; cfg?: Cfg; enabled?: boolean; installId?: string; lastError?: string; revoked?: boolean; check?: string }

const CHECK_URL = "http://check.findmichi.invalid/";
const LAN_BYPASS = ["<local>", "localhost", "127.0.0.0/8", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"];

async function state(): Promise<State> { return (await chrome.storage.local.get(null)) as State; }
async function save(p: Partial<State>): Promise<void> { await chrome.storage.local.set(p); }

export function normalizeServer(raw: string): string {
  const u = new URL(raw.trim());
  if (u.protocol !== "https:" && !(u.protocol === "http:" && u.hostname === "localhost")) throw new Error("Server address must start with https://");
  if (u.username || u.password) throw new Error("Server address must not contain credentials");
  return u.origin;
}

async function preconfigured(): Promise<string> {
  try {
    const r = await fetch(chrome.runtime.getURL("config.json"));
    const j = (await r.json()) as { server?: unknown };
    return typeof j.server === "string" && j.server ? normalizeServer(j.server) : "";
  } catch { return ""; }
}

// ---------- proxy auth ----------
const tries = new Map<string, number>();
chrome.webRequest.onAuthRequired.addListener(
  (details, callback) => {
    const cb = callback as (r: chrome.webRequest.BlockingResponse) => void;
    if (!details.isProxy) { cb({}); return; }
    state().then((s) => {
      const c = s.cfg;
      if (!s.enabled || !c || !details.challenger || details.challenger.host !== c.proxy.host || Number(details.challenger.port) !== Number(c.proxy.port)) { cb({}); return; }
      const n = (tries.get(details.requestId) ?? 0) + 1;
      tries.set(details.requestId, n);
      if (n > 1) { cb({ cancel: true }); void onRejected(); return; }
      cb({ authCredentials: { username: c.username, password: c.password } });
    }).catch(() => cb({}));
  },
  { urls: ["<all_urls>"] },
  ["asyncBlocking"],
);
const forget = (d: { requestId: string }) => { tries.delete(d.requestId); };
chrome.webRequest.onCompleted.addListener(forget, { urls: ["<all_urls>"] });
chrome.webRequest.onErrorOccurred.addListener(forget, { urls: ["<all_urls>"] });

function basic(c: Cfg): string { return "Basic " + btoa(c.username + ":" + c.password); }

async function deviceStatus(): Promise<"none" | "active" | "invalid" | "unknown"> {
  const s = await state();
  if (!s.cfg || !s.server) return "none";
  try {
    const r = await fetch(s.server + "/api/v1/device", { headers: { Authorization: basic(s.cfg) }, cache: "no-store", credentials: "omit" });
    if (r.status === 401) return "invalid";
    if (r.ok) return "active";
  } catch { /* offline */ }
  return "unknown";
}

let rejecting = false;
async function onRejected(): Promise<void> {
  if (rejecting) return;
  rejecting = true;
  try {
    if ((await deviceStatus()) === "invalid") { await disable("This device was removed in the panel. Pair again."); await save({ revoked: true }); }
    else await save({ lastError: "The proxy rejected the credentials." });
  } finally { setTimeout(() => { rejecting = false; }, 5000); }
}

// ---------- on / off ----------
async function applyProxy(s: State): Promise<void> {
  const c = s.cfg!;
  const bypassList = Array.from(new Set([...LAN_BYPASS, ...(c.bypass ?? []), new URL(s.server!).hostname]));
  await chrome.proxy.settings.set({ value: { mode: "fixed_servers", rules: { singleProxy: { scheme: "https", host: c.proxy.host, port: Number(c.proxy.port) }, bypassList } }, scope: "regular" });
  try { await chrome.privacy.network.webRTCIPHandlingPolicy.set({ value: "disable_non_proxied_udp" }); } catch { /* optional */ }
}

async function setIcon(on: boolean): Promise<void> {
  const p = on ? "on" : "off";
  await chrome.action.setIcon({ path: { 16: `icons/${p}16.png`, 32: `icons/${p}32.png` } }).catch(() => undefined);
}

async function enable(): Promise<void> {
  const s = await state();
  if (!s.cfg) throw new Error("Pair this browser first.");
  const lvl = (await chrome.proxy.settings.get({})) as unknown as { levelOfControl?: string };
  if (lvl.levelOfControl === "controlled_by_other_extensions" || lvl.levelOfControl === "not_controllable") throw new Error("Another extension or a policy controls the proxy setting.");
  await save({ enabled: true, lastError: "", check: "" });
  await applyProxy(s);
  await setIcon(true);
}

async function disable(reason = ""): Promise<void> {
  await chrome.proxy.settings.clear({ scope: "regular" });
  try { await chrome.privacy.network.webRTCIPHandlingPolicy.clear({}); } catch { /* optional */ }
  await save({ enabled: false, lastError: reason, check: "" });
  await setIcon(false);
}

async function installId(): Promise<string> {
  const s = await state();
  if (s.installId && /^[0-9a-f-]{36}$/.test(s.installId)) return s.installId;
  const id = crypto.randomUUID();
  await save({ installId: id });
  return id;
}

async function pair(serverRaw: string, code: string, fp: string): Promise<void> {
  const server = normalizeServer(serverRaw);
  const r = await fetch(server + "/api/v1/pair", {
    method: "POST", headers: { "Content-Type": "application/json" }, cache: "no-store", credentials: "omit",
    body: JSON.stringify({ code: String(code).slice(0, 40), client: "Chrome", install_id: await installId(), fp: /^[0-9a-f]{64}$/.test(fp) ? fp : "" }),
  });
  let j: Record<string, unknown> = {};
  try { j = (await r.json()) as Record<string, unknown>; } catch { /* empty */ }
  if (r.status === 429) throw new Error(`Too many wrong attempts. Try again in ${Math.ceil(Number(j.retry_after ?? 60) / 60)} min.`);
  if (!r.ok) throw new Error(typeof j.error === "string" ? j.error : `Pairing failed (${r.status}).`);
  const p = j.proxy as { scheme?: string; host?: string; port?: number } | undefined;
  if (typeof j.username !== "string" || typeof j.password !== "string" || !p || p.scheme !== "https" || typeof p.host !== "string") throw new Error("Unexpected server response.");
  const cfg: Cfg = { username: j.username, password: j.password, deviceName: String(j.device_name ?? ""), proxy: { host: p.host, port: Number(p.port ?? 443) }, bypass: Array.isArray(j.bypass) ? j.bypass.map(String) : [] };
  await save({ server, cfg, revoked: false, lastError: "" });
}

async function unpair(): Promise<void> {
  const s = await state();
  if (s.enabled) await disable();
  if (s.cfg && s.server) {
    try { await fetch(s.server + "/api/v1/device/unpair", { method: "POST", headers: { Authorization: basic(s.cfg) }, credentials: "omit" }); } catch { /* offline */ }
  }
  await chrome.storage.local.remove(["cfg", "enabled", "lastError", "revoked", "check"]);
}

async function check(): Promise<string> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const r = await fetch(CHECK_URL, { cache: "no-store", credentials: "omit", signal: ctl.signal });
    const j = (await r.json()) as { ok?: boolean; exit?: boolean };
    const msg = j.ok ? (j.exit ? "Connected, internet exit allowed" : "Connected, internet exit blocked by admin") : "Unexpected answer";
    await save({ check: msg });
    return msg;
  } catch { await save({ check: "Not reachable through the tunnel" }); return "Not reachable through the tunnel"; }
  finally { clearTimeout(t); }
}

async function restore(): Promise<void> {
  const s = await state();
  if (s.enabled && s.cfg && s.server) { await applyProxy(s); await setIcon(true); } else await setIcon(false);
}
chrome.runtime.onStartup.addListener(() => { void restore(); });
chrome.runtime.onInstalled.addListener(() => { void installId().then(restore); });

chrome.runtime.onMessage.addListener((msg: { cmd?: string; server?: string; code?: string; fp?: string }, sender, reply) => {
  if (sender.id !== chrome.runtime.id) return false;
  (async () => {
    switch (msg.cmd) {
      case "pair": await pair(msg.server ?? "", msg.code ?? "", msg.fp ?? ""); return {};
      case "on": await enable(); return {};
      case "off": await disable(); return {};
      case "unpair": await unpair(); return {};
      case "check": return { check: await check() };
      case "verify": if ((await deviceStatus()) === "invalid") { await disable("This device was removed in the panel. Pair again."); await save({ revoked: true }); } return {};
      case "status": {
        const s = await state();
        return { paired: !!s.cfg, enabled: !!s.enabled, server: s.server || (await preconfigured()), device: s.cfg?.deviceName ?? "", lastError: s.lastError ?? "", check: s.check ?? "", revoked: !!s.revoked };
      }
      default: throw new Error("unknown command");
    }
  })().then((r) => reply({ ok: true, ...r }), (e: unknown) => reply({ ok: false, error: e instanceof Error ? e.message : String(e) }));
  return true;
});
