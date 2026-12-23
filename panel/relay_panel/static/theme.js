// Tema panel: "auto" (ikut perangkat), "light", atau "dark". Dimuat di <head> tanpa defer
// supaya tema terpasang sebelum halaman digambar (tidak berkedip).
(function () {
  "use strict";
  var KEY = "rp-theme";
  var root = document.documentElement;

  function get() {
    try { return localStorage.getItem(KEY) || "auto"; } catch (e) { return "auto"; }
  }
  function apply(mode) {
    if (mode === "light" || mode === "dark") root.setAttribute("data-theme", mode);
    else root.removeAttribute("data-theme");
    var btns = document.querySelectorAll("[data-set-theme]");
    for (var i = 0; i < btns.length; i++) {
      btns[i].setAttribute("aria-pressed", btns[i].getAttribute("data-set-theme") === mode ? "true" : "false");
    }
  }
  apply(get());

  document.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest("[data-set-theme]");
    if (!b) return;
    var mode = b.getAttribute("data-set-theme");
    try { localStorage.setItem(KEY, mode); } catch (err) { /* mode privat: tetap berlaku di halaman ini */ }
    apply(mode);
  });
  document.addEventListener("DOMContentLoaded", function () { apply(get()); });
})();
