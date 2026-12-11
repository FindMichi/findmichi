// SPDX-License-Identifier: AGPL-3.0-only
// Abuse-protection fingerprint: a SHA-256 of a few stable browser signals, sent only with
// login forms and used solely as an extra ban key after failed attempts.
(function () {
  "use strict";
  var el = document.getElementById("fp");
  if (!el || !window.crypto || !crypto.subtle || !window.TextEncoder) return;
  var nav = navigator, scr = window.screen || {}, uad = nav.userAgentData || {};
  var tz = "";
  try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (e) {}
  var signals = [
    nav.userAgent || "",
    uad.platform || nav.platform || "",
    (uad.brands || []).map(function (b) { return b.brand + "/" + b.version; }).sort().join(","),
    (nav.languages && nav.languages.join(",")) || nav.language || "",
    tz,
    scr.width + "x" + scr.height + "x" + scr.colorDepth + "@" + (window.devicePixelRatio || 1),
    String(nav.hardwareConcurrency || 0)
  ].join("|");
  crypto.subtle.digest("SHA-256", new TextEncoder().encode(signals)).then(function (buf) {
    el.value = Array.prototype.map.call(new Uint8Array(buf), function (b) {
      return ("0" + b.toString(16)).slice(-2);
    }).join("");
  }).catch(function () {});
})();
