// SPDX-License-Identifier: Apache-2.0
// Popup UI. Writes text with textContent only; never parses HTML.

type Reply = { ok: boolean; error?: string; paired?: boolean; enabled?: boolean; server?: string; device?: string; lastError?: string; check?: string };
const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const send = (m: object) => chrome.runtime.sendMessage(m) as Promise<Reply>;

async function fingerprint(): Promise<string> {
  try {
    const u = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData;
    let tz = "";
    try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch { /* none */ }
    const sig = [navigator.userAgent, u?.platform ?? "", (navigator.languages || []).join(","), tz,
      `${screen.width}x${screen.height}x${screen.colorDepth}@${devicePixelRatio}`, String(navigator.hardwareConcurrency || 0)].join("|");
    const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(sig));
    return Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
  } catch { return ""; }
}

async function refresh(): Promise<void> {
  const s = await send({ cmd: "status" });
  $("pairView").hidden = !!s.paired;
  $("mainView").hidden = !s.paired;
  if (!s.paired) { if (!$<HTMLInputElement>("server").value) $<HTMLInputElement>("server").value = s.server ?? ""; $("perr").textContent = s.lastError ?? ""; return; }
  $("state").textContent = s.enabled ? "Protected" : "Off";
  $("dot").classList.toggle("on", !!s.enabled);
  $("toggle").textContent = s.enabled ? "Disconnect" : "Connect";
  $("device").textContent = s.device ?? "";
  $("srv").textContent = s.server ?? "";
  $("check").textContent = s.check || "—";
  $("merr").textContent = s.lastError ?? "";
}

$("code").addEventListener("input", (e) => {
  const el = e.target as HTMLInputElement;
  const v = el.value.toUpperCase().replace(/[^0-9A-Z]/g, "").slice(0, 20);
  el.value = (v.match(/.{1,5}/g) ?? []).join("-");
});
$("pair").addEventListener("click", async () => {
  const b = $<HTMLButtonElement>("pair");
  b.disabled = true;
  const r = await send({ cmd: "pair", server: $<HTMLInputElement>("server").value, code: $<HTMLInputElement>("code").value, fp: await fingerprint() });
  b.disabled = false;
  if (!r.ok) { $("perr").textContent = r.error ?? "Error"; return; }
  $<HTMLInputElement>("code").value = "";
  await refresh();
});
$("toggle").addEventListener("click", async () => {
  const s = await send({ cmd: "status" });
  const r = await send({ cmd: s.enabled ? "off" : "on" });
  if (!r.ok) $("merr").textContent = r.error ?? "Error";
  await refresh();
  if (!s.enabled && r.ok) { await send({ cmd: "check" }); await refresh(); }
});
$("verify").addEventListener("click", async () => { await send({ cmd: "verify" }); await send({ cmd: "check" }); await refresh(); });
$("unpair").addEventListener("click", async () => { await send({ cmd: "unpair" }); await refresh(); });
$("theme").addEventListener("click", () => {
  const root = document.documentElement;
  const cur = root.dataset.theme ?? (matchMedia("(prefers-color-scheme: dark)").matches ? "night" : "day");
  root.dataset.theme = cur === "night" ? "day" : "night";
  void chrome.storage.local.set({ theme: root.dataset.theme });
});
void chrome.storage.local.get("theme").then((t) => { if (t.theme === "day" || t.theme === "night") document.documentElement.dataset.theme = t.theme as string; });
void refresh().then(() => send({ cmd: "verify" })).then(refresh);
