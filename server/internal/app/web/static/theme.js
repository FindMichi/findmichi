// SPDX-License-Identifier: AGPL-3.0-only
// Day/night theme: follows the system unless the user picked one (stored locally only).
(function () {
  "use strict";
  var root = document.documentElement;
  var saved = null;
  try { saved = localStorage.getItem("fm-theme"); } catch (e) {}
  if (saved === "day" || saved === "night") root.setAttribute("data-theme", saved);
  document.addEventListener("DOMContentLoaded", function () {
    var b = document.getElementById("theme");
    if (!b) return;
    b.addEventListener("click", function () {
      var cur = root.getAttribute("data-theme") ||
        (window.matchMedia("(prefers-color-scheme: dark)").matches ? "night" : "day");
      var next = cur === "night" ? "day" : "night";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("fm-theme", next); } catch (e) {}
    });
  });
})();
