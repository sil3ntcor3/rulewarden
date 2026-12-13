// rulewarden UI behaviour. No inline handlers, no innerHTML, no eval (CSP: script-src 'self').
(function () {
  "use strict";
  var root = document.documentElement;

  function store(key, value) {
    try { if (value === null) localStorage.removeItem(key); else localStorage.setItem(key, value); } catch (e) { /* ignore */ }
  }

  function prefersDark() {
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  }

  // Theme: light <-> dark, starting from the effective theme.
  function toggleTheme() {
    var cur = root.getAttribute("data-theme") || (prefersDark() ? "dark" : "light");
    var next = cur === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    store("rw-theme", next);
  }

  function toggleDensity() {
    if (root.getAttribute("data-density") === "compact") {
      root.removeAttribute("data-density");
      store("rw-density", null);
    } else {
      root.setAttribute("data-density", "compact");
      store("rw-density", "compact");
    }
  }

  // Confirmation for destructive forms. data-confirm on the form or the submit button;
  // data-confirm-if="VALUE" only asks when the form's select has that value.
  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (!(form instanceof HTMLFormElement)) return;
    var btn = ev.submitter;
    var msg = (btn && btn.getAttribute("data-confirm")) || form.getAttribute("data-confirm");
    if (!msg) return;
    var only = form.getAttribute("data-confirm-if");
    if (only) {
      var sel = form.querySelector("select");
      if (!sel || sel.value !== only) return;
    }
    if (!window.confirm(msg)) ev.preventDefault();
  }, true);

  // Countdowns from data-deadline (RFC 3339). Re-queried each tick so htmx swaps are picked up.
  function tick() {
    var now = Date.now();
    document.querySelectorAll("[data-deadline]").forEach(function (el) {
      var t = Date.parse(el.getAttribute("data-deadline"));
      if (isNaN(t)) return;
      var left = Math.max(0, Math.round((t - now) / 1000));
      el.textContent = left > 0 ? left + " s" : "rolling back…";
    });
  }

  function setupRowFilter() {
    var input = document.getElementById("row-filter");
    var table = document.getElementById("rules-table");
    if (!input || !table) return;
    input.addEventListener("input", function () {
      var q = input.value.trim().toLowerCase();
      table.querySelectorAll("tbody tr").forEach(function (tr) {
        tr.classList.toggle("hidden", q !== "" && tr.textContent.toLowerCase().indexOf(q) === -1);
      });
    });
  }

  // Drag-and-drop reorder. Posts the new 1-based position; the server re-renders.
  function setupSortable() {
    if (typeof Sortable === "undefined") return;
    document.querySelectorAll("tbody[data-sortable]").forEach(function (tbody) {
      var base = tbody.getAttribute("data-sortable");
      Sortable.create(tbody, {
        handle: ".handle",
        draggable: "tr[data-movable]",
        animation: 120,
        onEnd: function (ev) {
          var row = ev.item;
          var from = row.getAttribute("data-index");
          var order = Array.prototype.slice.call(tbody.querySelectorAll("tr[data-index]"));
          var to = order.indexOf(row) + 1;
          if (!from || to < 1 || String(to) === from) return;
          var body = new URLSearchParams();
          body.set("to", String(to));
          fetch(base + "/" + encodeURIComponent(from) + "/move", {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: body.toString()
          }).then(function () { window.location.reload(); },
                  function () { window.location.reload(); });
        }
      });
    });
  }

  // Rule editor: show the fields for the chosen mode and target.
  function setupEditor() {
    var form = document.getElementById("rule-form");
    if (!form) return;
    function sync() {
      var modeEl = form.querySelector("input[name=mode]:checked");
      var mode = modeEl ? modeEl.value : "form";
      form.querySelectorAll("[data-mode]").forEach(function (el) {
        el.classList.toggle("hidden", el.getAttribute("data-mode") !== mode);
      });
      form.querySelectorAll("select[data-address]").forEach(function (sel) {
        var field = document.getElementById(sel.getAttribute("data-address"));
        field.disabled = !!sel.value;
        field.classList.toggle("hidden", field.disabled);
      });
      var target = form.querySelector("select[name=target]");
      var tv = target ? target.value : "";
      form.querySelectorAll("[data-target]").forEach(function (el) {
        var wanted = el.getAttribute("data-target").split(" ");
        el.classList.toggle("hidden", wanted.indexOf(tv) === -1);
      });
    }
    form.addEventListener("change", sync, true);
    sync();
  }

  // Risky apply: enable the button only when the phrase is typed exactly.
  function setupPhrase() {
    var form = document.getElementById("apply-form");
    if (!form) return;
    var phrase = form.getAttribute("data-phrase");
    var input = document.getElementById("phrase");
    var btn = document.getElementById("apply-btn");
    if (!phrase || !input || !btn || btn.disabled) return;
    function sync() { btn.disabled = input.value.trim() !== phrase; }
    input.addEventListener("input", sync);
    sync();
  }

  document.addEventListener("DOMContentLoaded", function () {
    var t = document.getElementById("theme-toggle");
    if (t) t.addEventListener("click", toggleTheme);
    var d = document.getElementById("density-toggle");
    if (d) d.addEventListener("click", toggleDensity);
    setupRowFilter();
    setupSortable();
    setupEditor();
    setupPhrase();
    tick();
    window.setInterval(tick, 1000);
  });
})();
