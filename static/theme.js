// Apply saved or system theme before first paint (kept external for the strict CSP).
(function () {
  var saved = localStorage.getItem("cs-theme");
  if (saved) document.documentElement.setAttribute("data-theme", saved);
  else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches)
    document.documentElement.setAttribute("data-theme", "dark");
})();
