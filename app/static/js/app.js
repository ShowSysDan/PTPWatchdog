/* PTPWatchdog: small page behaviours shared by every page. */
(function () {
  "use strict";
  // <form data-confirm="..."> asks before submitting. The text is read from an
  // (HTML-escaped) attribute, never built into inline JavaScript.
  document.addEventListener("submit", function (e) {
    var msg = e.target.getAttribute && e.target.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) e.preventDefault();
  });

  // <select data-shows="static" data-target="#id">: the field in #id is only
  // for that choice.
  document.querySelectorAll("select[data-target]").forEach(function (sel) {
    var field = document.querySelector(sel.getAttribute("data-target"));
    function sync() {
      var on = sel.value === sel.getAttribute("data-shows");
      field.hidden = !on;
      field.querySelectorAll("input").forEach(function (i) { i.required = on; });
    }
    sel.addEventListener("change", sync);
    sync();
  });

  // ---- live updates ----
  // <main data-live="URL"> fetches that page again every LIVE_MS and swaps in
  // the contents of each [data-live-region]. Everything outside those regions
  // (forms, messages) is left alone. The new HTML is the server's own
  // autoescaped page, parsed with DOMParser (which runs no scripts).
  var main = document.querySelector("main[data-live]");
  if (!main || !window.fetch) return;
  var LIVE_MS = 5000, busy = false;
  var status = document.querySelector(".live-status");

  function say(text, problem) {
    status.hidden = false;
    status.textContent = text;
    status.classList.toggle("problem", !!problem);
  }

  function refresh() {
    if (busy || document.hidden) return;
    busy = true;
    fetch(main.getAttribute("data-live"), { credentials: "same-origin", cache: "no-store" })
      .then(function (r) {
        if (r.redirected && /\/login/.test(r.url)) { window.location.reload(); return null; }
        if (r.status === 403) { window.location.reload(); return null; }   // access removed: say so
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.text();
      })
      .then(function (html) {
        if (html === null) return;
        var doc = new DOMParser().parseFromString(html, "text/html");
        document.querySelectorAll("[data-live-region]").forEach(function (region) {
          var name = region.getAttribute("data-live-region");
          var fresh = doc.querySelector('[data-live-region="' + name + '"]');
          if (!fresh) return;
          // Always swapped in, or a focused link would freeze the page on an old
          // state. The focus goes back to the same link.
          var focus = document.activeElement;
          var href = region.contains(focus) && focus.getAttribute("href");
          region.replaceChildren.apply(region, Array.prototype.map.call(
            fresh.childNodes, function (n) { return document.importNode(n, true); }));
          if (href) {
            var link = Array.prototype.find.call(region.querySelectorAll("a[href]"),
              function (a) { return a.getAttribute("href") === href; });
            if (link) link.focus({ preventScroll: true });
          }
        });
        document.title = doc.title;
        say("Live, updated " + new Date().toLocaleTimeString());
      })
      .catch(function () { say("PTPWatchdog does not answer. This page tries again.", true); })
      .then(function () { busy = false; });
  }

  say("Live");
  setInterval(refresh, LIVE_MS);
  document.addEventListener("visibilitychange", refresh);
})();
