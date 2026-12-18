// Theme toggle, matrix background for active mode, language for static sections, score ring, scroll to results, scan history.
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
    document.querySelectorAll("[data-uz][data-en][data-ru]").forEach(function (el) {
      el.textContent = el.getAttribute("data-" + lang) || el.getAttribute("data-en");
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
  // Matrix background follows the scan mode: passive = normal page, active = digital rain.
  var activeBtn = document.getElementById("modeActiveBtn");
  function syncMatrix() {
    if (activeBtn.classList.contains("active")) root.setAttribute("data-matrix", "on");
    else root.removeAttribute("data-matrix");
  }
  new MutationObserver(syncMatrix).observe(activeBtn, { attributes: true, attributeFilter: ["class"] });
  syncMatrix();

  // Recent website scans, kept only in this browser (localStorage).
  var HISTORY_KEY = "cs-history";
  var HISTORY_MAX = 8;
  var historyBox = document.getElementById("historyBox");
  var historyList = document.getElementById("historyList");

  function loadHistory() {
    try {
      var data = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
      return Array.isArray(data) ? data : [];
    } catch (e) {
      return [];
    }
  }

  function renderHistory() {
    var items = loadHistory();
    historyList.textContent = "";
    historyBox.classList.toggle("hidden", items.length === 0);
    items.forEach(function (it) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "history-item mono";
      var cls = it.s >= 80 ? "good" : it.s >= 55 ? "warn" : "bad";
      var badge = document.createElement("span");
      badge.className = "history-score " + cls;
      badge.textContent = it.g + " · " + it.s;
      var name = document.createElement("span");
      name.textContent = it.t;
      btn.appendChild(badge);
      btn.appendChild(name);
      btn.title = it.d || "";
      btn.addEventListener("click", function () {
        var input = document.getElementById("domainInput");
        input.value = it.t;
        var form = document.getElementById("webScanForm");
        if (form.requestSubmit) form.requestSubmit();
        else document.getElementById("webScanBtn").click();
      });
      historyList.appendChild(btn);
    });
  }

  function saveCurrentScan() {
    if (!document.getElementById("tabWeb").classList.contains("active")) return;
    var target = (document.getElementById("resTarget").textContent || "").replace(/\s*\[[^\]]*\]\s*$/, "").trim();
    var score = parseInt(num.textContent, 10);
    var grade = (document.getElementById("scoreGrade").textContent || "").replace(/^Grade\s*/, "").trim();
    if (!target || isNaN(score)) return;
    var items = loadHistory().filter(function (it) {
      return it.t !== target;
    });
    items.unshift({ t: target, s: score, g: grade || "-", d: new Date().toLocaleString() });
    localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, HISTORY_MAX)));
    renderHistory();
  }

  document.getElementById("historyClear").addEventListener("click", function () {
    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
  });

  new MutationObserver(function () {
    if (!results.classList.contains("hidden")) saveCurrentScan();
  }).observe(document.getElementById("resTimestamp"), { childList: true, characterData: true, subtree: true });

  renderHistory();
})();
