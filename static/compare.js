// "Compared with your last check": when a site is checked again in this browser,
// show how the score changed and which problems were fixed or are new.
// Snapshots live only in this browser (localStorage), one per site and mode.
(function () {
  var PREFIX = "cs-snap:";
  var L = {
    uz: { title: "📈 Oldingi tekshiruvga nisbatan", prev: "Oldingi", now: "Hozir", fixed: "✅ Tuzatilgan", added: "⚠️ Yangi paydo bo'lgan", same: "O'zgarish yo'q: kamchiliklar avvalgidek.", none: "yo'q" },
    en: { title: "📈 Compared with your last check", prev: "Before", now: "Now", fixed: "✅ Fixed", added: "⚠️ New", same: "No change: the same issues as before.", none: "none" },
    ru: { title: "📈 По сравнению с прошлой проверкой", prev: "Было", now: "Стало", fixed: "✅ Исправлено", added: "⚠️ Появилось", same: "Без изменений: те же проблемы, что и раньше.", none: "нет" },
  };

  function keyOf(f) {
    return (f.id || "") + "|" + (f.title_en || f.title_uz || f.title || "");
  }
  function titleOf(t, lang) {
    return t[lang] || t.en || t.uz || "";
  }
  function snapshot(result) {
    var items = {};
    (result.findings || []).forEach(function (f) {
      if (f.severity === "info") return;
      items[keyOf(f)] = { uz: f.title_uz || f.title || "", en: f.title_en || "", ru: f.title_ru || "" };
    });
    return { ts: result.timestamp, s: result.summary.score, g: result.summary.grade, d: new Date().toLocaleString(), items: items };
  }
  function load(k) {
    try { return JSON.parse(localStorage.getItem(k) || "null"); } catch (e) { return null; }
  }
  function li(text) {
    var el = document.createElement("li");
    el.textContent = text;
    return el;
  }

  function render(result, lang) {
    var box = document.getElementById("compareBox");
    if (!box) return;
    box.classList.add("hidden");
    if (result.scan_type !== "website" || !result.summary) return;
    var k = PREFIX + result.target + "|" + (result.mode || "passive");
    var store = load(k) || {};
    if (!store.cur || store.cur.ts !== result.timestamp) {
      // A new check of this site: the last one becomes "before".
      store = { prev: store.cur || null, cur: snapshot(result) };
      try { localStorage.setItem(k, JSON.stringify(store)); } catch (e) {}
    }
    var prev = store.prev, cur = store.cur;
    if (!prev) return;
    var t = L[lang] || L.uz;
    var fixed = Object.keys(prev.items).filter(function (x) { return !cur.items[x]; });
    var added = Object.keys(cur.items).filter(function (x) { return !prev.items[x]; });
    var diff = cur.s - prev.s;

    box.textContent = "";
    var h = document.createElement("div");
    h.className = "cmp-title";
    h.textContent = t.title + " (" + prev.d + ")";
    var row = document.createElement("div");
    row.className = "cmp-row";
    row.innerHTML =
      '<span class="cmp-chip"></span><span class="cmp-arrow">→</span><span class="cmp-chip cmp-now"></span><span class="cmp-diff"></span>';
    row.children[0].textContent = t.prev + ": " + prev.g + " · " + prev.s;
    row.children[2].textContent = t.now + ": " + cur.g + " · " + cur.s;
    row.children[3].textContent = (diff > 0 ? "+" : "") + diff;
    row.children[3].className = "cmp-diff " + (diff > 0 ? "up" : diff < 0 ? "down" : "flat");
    box.appendChild(h);
    box.appendChild(row);

    if (!fixed.length && !added.length) {
      var p = document.createElement("p");
      p.className = "cmp-same";
      p.textContent = t.same;
      box.appendChild(p);
    } else {
      var cols = document.createElement("div");
      cols.className = "cmp-cols";
      [[t.fixed, fixed, prev, "fixed"], [t.added, added, cur, "added"]].forEach(function (c) {
        var col = document.createElement("div");
        col.className = "cmp-col cmp-" + c[3];
        var hh = document.createElement("div");
        hh.className = "cmp-col-title";
        hh.textContent = c[0] + " (" + c[1].length + ")";
        var ul = document.createElement("ul");
        if (c[1].length) c[1].forEach(function (x) { ul.appendChild(li(titleOf(c[2].items[x], lang))); });
        else ul.appendChild(li("— " + t.none));
        col.appendChild(hh);
        col.appendChild(ul);
        cols.appendChild(col);
      });
      box.appendChild(cols);
    }
    box.classList.remove("hidden");
  }

  window.CloudSecCompare = { render: render };
})();
