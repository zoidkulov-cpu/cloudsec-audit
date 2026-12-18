// Apply saved theme and background settings before first paint (kept external for the strict CSP).
// Dark "matrix" theme is the default.
(function () {
  var root = document.documentElement;
  var saved = localStorage.getItem("cs-theme");
  root.setAttribute("data-theme", saved === "light" ? "light" : "dark");
  if (localStorage.getItem("cs-matrix") === "off") root.setAttribute("data-matrix", "off");
})();
