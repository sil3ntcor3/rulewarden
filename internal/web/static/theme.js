// Applies the saved theme and density before first paint. Loaded synchronously in <head>.
(function () {
  "use strict";
  var root = document.documentElement;
  try {
    var t = localStorage.getItem("rw-theme");
    if (t === "light" || t === "dark") root.setAttribute("data-theme", t);
    if (localStorage.getItem("rw-density") === "compact") root.setAttribute("data-density", "compact");
  } catch (e) { /* storage unavailable: use defaults */ }
})();
