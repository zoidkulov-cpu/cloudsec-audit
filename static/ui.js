// Theme toggle, language for static sections, score ring, scroll to results.
(function () {
  var root = document.documentElement;
  document.getElementById("themeToggle").addEventListener("click", function () {
    var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    localStorage.setItem("cs-theme", next);
  });

  function applyLang() {
    var lang = document.getElementById("langSelect").value || "uz";
    root.setAttribute("lang", lang);
    document.querySelectorAll("[data-uz][data-en]").forEach(function (el) {
      el.textContent = el.getAttribute("data-" + lang);
    });
  }
  document.getElementById("langSelect").addEventListener("change", applyLang);

  // Score gauge: draw the ring from the number app.js writes.
  var num = document.getElementById("scoreNum");
  var circle = document.getElementById("scoreCircle");
  function syncScore() {
    var v = parseInt(num.textContent, 10);
    circle.style.setProperty("--score", isNaN(v) ? 0 : Math.max(0, Math.min(100, v)));
  }
  new MutationObserver(syncScore).observe(num, { childList: true, characterData: true, subtree: true });

  // Scroll to results when they appear.
  var results = document.getElementById("resultsSection");
  new MutationObserver(function () {
    if (!results.classList.contains("hidden")) {
      results.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }).observe(results, { attributes: true, attributeFilter: ["class"] });
})();
