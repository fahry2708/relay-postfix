// Panel Relay: interaksi kecil tanpa library eksternal (CSP script-src 'self').
(function () {
  "use strict";
  var body = document.body;

  // Konfirmasi untuk tombol yang punya data-confirm.
  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-confirm]");
    if (b && !window.confirm(b.getAttribute("data-confirm"))) {
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    if (e.target.closest("[data-toggle-sidebar]")) body.classList.toggle("nav-open");
    if (e.target.closest("[data-close-sidebar]")) body.classList.remove("nav-open");
    var d = e.target.closest("[data-dismiss]");
    if (d) d.parentElement.remove();
  }, true);

  // Checkbox "pilih semua" + jumlah terpilih di bulkbar.
  function updateCount(form) {
    var out = form.querySelector("[data-selected-count]");
    if (!out) return;
    var n = form.querySelectorAll('input[type=checkbox][name="' + out.getAttribute("data-selected-count") + '"]:checked').length;
    out.textContent = n ? n + " dipilih" : "Pilih email di tabel";
  }
  document.addEventListener("change", function (e) {
    var t = e.target, form = t.closest("form");
    var name = t.getAttribute && t.getAttribute("data-checkall");
    if (name && form) {
      form.querySelectorAll('input[type=checkbox][name="' + name + '"]').forEach(function (c) { c.checked = t.checked; });
    }
    if (form) updateCount(form);
  });
  document.querySelectorAll("form").forEach(updateCount);

  // Cegah klik ganda pada form POST.
  document.addEventListener("submit", function (e) {
    var f = e.target;
    if (f.method && f.method.toLowerCase() === "post") {
      setTimeout(function () { f.querySelectorAll("button").forEach(function (b) { b.disabled = true; }); }, 0);
    }
  });

  // Notifikasi sukses hilang sendiri.
  document.querySelectorAll(".toast.ok").forEach(function (t) {
    setTimeout(function () { t.classList.add("hide"); setTimeout(function () { t.remove(); }, 400); }, 6000);
  });

  // Tombol "/" fokus ke pencarian cepat.
  document.addEventListener("keydown", function (e) {
    if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
      var q = document.querySelector(".quicksearch input");
      if (q) { e.preventDefault(); q.focus(); }
    }
    if (e.key === "Escape") body.classList.remove("nav-open");
  });

  // Refresh otomatis (hanya saat tab terlihat).
  var r = document.querySelector("[data-refresh]");
  if (r) {
    var sec = parseInt(r.getAttribute("data-refresh"), 10) || 60;
    setInterval(function () { if (document.visibilityState === "visible") window.location.reload(); }, sec * 1000);
  }
})();
