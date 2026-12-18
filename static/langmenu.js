// Language picker with flag images (emoji flags don't show on Windows).
// The original <select id="langSelect"> stays in the page (hidden) and keeps driving all language logic.
(function () {
  "use strict";
  var sel = document.getElementById("langSelect");
  if (!sel) return;

  var LANGS = [
    { v: "uz", code: "UZ", name: "O'zbekcha" },
    { v: "en", code: "EN", name: "English" },
    { v: "ru", code: "RU", name: "Русский" },
  ];

  function flag(v) {
    var img = document.createElement("img");
    img.src = "/static/flags/" + (v === "en" ? "gb" : v) + ".svg";
    img.alt = "";
    img.width = 22;
    img.height = 15;
    img.className = "lang-flag";
    return img;
  }

  var wrap = document.createElement("div");
  wrap.className = "lang-menu";
  var btn = document.createElement("button");
  btn.type = "button";
  btn.className = "lang-btn";
  btn.setAttribute("aria-haspopup", "listbox");
  btn.setAttribute("aria-expanded", "false");
  btn.setAttribute("aria-label", sel.getAttribute("aria-label") || "Language");
  var list = document.createElement("ul");
  list.className = "lang-list hidden";
  list.setAttribute("role", "listbox");

  LANGS.forEach(function (l) {
    var li = document.createElement("li");
    li.setAttribute("role", "option");
    li.setAttribute("data-v", l.v);
    li.tabIndex = -1;
    li.appendChild(flag(l.v));
    var code = document.createElement("strong");
    code.textContent = l.code;
    var name = document.createElement("span");
    name.className = "lang-name";
    name.textContent = l.name;
    li.appendChild(code);
    li.appendChild(name);
    list.appendChild(li);
  });

  function render() {
    var cur = LANGS.filter(function (l) { return l.v === sel.value; })[0] || LANGS[0];
    btn.textContent = "";
    btn.appendChild(flag(cur.v));
    var code = document.createElement("strong");
    code.textContent = cur.code;
    btn.appendChild(code);
    var caret = document.createElement("span");
    caret.className = "lang-caret";
    caret.textContent = "▾";
    btn.appendChild(caret);
    list.querySelectorAll("li").forEach(function (li) {
      li.setAttribute("aria-selected", li.getAttribute("data-v") === cur.v ? "true" : "false");
    });
  }

  function open(on) {
    list.classList.toggle("hidden", !on);
    btn.setAttribute("aria-expanded", on ? "true" : "false");
    if (on) {
      var active = list.querySelector('[aria-selected="true"]') || list.firstChild;
      active.focus();
    }
  }

  function choose(v) {
    open(false);
    btn.focus();
    if (sel.value === v) return;
    sel.value = v;
    sel.dispatchEvent(new Event("change", { bubbles: true }));
  }

  btn.addEventListener("click", function () { open(list.classList.contains("hidden")); });
  list.addEventListener("click", function (e) {
    var li = e.target.closest("li");
    if (li) choose(li.getAttribute("data-v"));
  });
  list.addEventListener("keydown", function (e) {
    var items = Array.prototype.slice.call(list.querySelectorAll("li"));
    var i = items.indexOf(document.activeElement);
    if (e.key === "ArrowDown") { e.preventDefault(); items[(i + 1) % items.length].focus(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); items[(i - 1 + items.length) % items.length].focus(); }
    else if (e.key === "Enter" || e.key === " ") { e.preventDefault(); if (i >= 0) choose(items[i].getAttribute("data-v")); }
    else if (e.key === "Escape") { open(false); btn.focus(); }
  });
  document.addEventListener("click", function (e) {
    if (!wrap.contains(e.target)) open(false);
  });
  sel.addEventListener("change", render);

  sel.classList.add("lang-select-native");
  sel.tabIndex = -1;
  sel.setAttribute("aria-hidden", "true");
  sel.parentNode.insertBefore(wrap, sel);
  wrap.appendChild(btn);
  wrap.appendChild(list);
  wrap.appendChild(sel);
  render();
})();
