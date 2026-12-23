// "PDF report" button: opens every finding's explanation and prints the results section.
// The browser's print dialog saves it as PDF ("Save as PDF"), which keeps all 3 languages'
// letters intact with no extra server library.
(function () {
  var HINT = {
    uz: "Chop etish oynasida «Printer» o'rniga «PDF sifatida saqlash» ni tanlang.",
    en: "In the print window, choose \"Save as PDF\" as the printer.",
    ru: "В окне печати выберите «Сохранить как PDF» вместо принтера.",
  };
  var opened = [];
  var oldTitle = "";
  var saved = null; // theme / matrix attributes to put back after printing
  var root = document.documentElement;

  function lang() {
    var sel = document.getElementById("langSelect");
    return sel && HINT[sel.value] ? sel.value : "uz";
  }

  function openAll() {
    var result = window.CloudSecLastResult;
    if (!result || !window.CloudSecExplain) return;
    document.querySelectorAll(".finding-card").forEach(function (card) {
      var panel = card.querySelector(".explain-panel");
      var f = (result.findings || [])[parseInt(card.getAttribute("data-idx"), 10)];
      if (!panel || !f || !panel.classList.contains("hidden")) return;
      window.CloudSecExplain.fill(panel, f);
      panel.classList.remove("hidden");
      opened.push(panel);
    });
  }

  function restore() {
    opened.forEach(function (p) { p.classList.add("hidden"); });
    opened = [];
    if (oldTitle) document.title = oldTitle;
    oldTitle = "";
    if (saved) {
      if (saved.theme) root.setAttribute("data-theme", saved.theme);
      else root.removeAttribute("data-theme");
      if (saved.matrix) root.setAttribute("data-matrix", saved.matrix);
      saved = null;
    }
  }

  function safeName(s) {
    return String(s || "audit").replace(/[^a-zA-Z0-9._-]+/g, "-").slice(0, 60);
  }

  document.addEventListener("click", function (e) {
    var btn = e.target.closest ? e.target.closest("#pdfBtn") : null;
    if (!btn) return;
    var result = window.CloudSecLastResult;
    if (!result) return;
    openAll();
    // Print on a light page, without the matrix background, whatever the screen theme.
    saved = { theme: root.getAttribute("data-theme"), matrix: root.getAttribute("data-matrix") };
    root.setAttribute("data-theme", "light");
    root.removeAttribute("data-matrix");
    oldTitle = document.title;
    // Browsers use the page title as the default PDF file name.
    document.title = "CloudSec-Audit-" + safeName(result.target) + "-" + (result.summary ? result.summary.grade : "");
    var note = document.getElementById("pdfHint");
    if (note) {
      note.textContent = "ℹ️ " + HINT[lang()];
      note.classList.remove("hidden");
    }
    window.print();
  });

  window.addEventListener("afterprint", restore);
})();
