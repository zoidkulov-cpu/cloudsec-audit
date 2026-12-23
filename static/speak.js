// Read finding sections aloud in the page's current language: Gemini voice (/api/tts) when the server has a key, else the browser voice.
// Click a finding's title, "why" / "how to fix" paragraph, evidence line or an explanation row:
// that section is read aloud. The "Where is this?" button reads the whole explanation.
// Clicking the section that is being read again stops it.
(function () {
  "use strict";
  var hasBrowserVoice = "speechSynthesis" in window && typeof SpeechSynthesisUtterance !== "undefined";
  var synth = hasBrowserVoice ? window.speechSynthesis : { cancel: function () {}, speak: function () {}, getVoices: function () { return []; }, speaking: false };
  var gemini = false; // set from /api/tts/status
  var audio = null;
  var pending = null; // AbortController of a running Gemini request
  var token = 0;
  var SPEAKABLE = ".finding-card .finding-title, .finding-card .finding-body > p, .finding-card .evidence-box, .finding-card .explain-row";
  var LOCALE = { uz: "uz-UZ", en: "en-US", ru: "ru-RU" };
  var T = {
    uz: { loading: "⏳ Ovoz tayyorlanmoqda…", speaking: "🔊 O'qilmoqda…", stop: "⏹ To'xtatish", hint: "Bosing — ovoz bilan o'qib beradi", noUz: "Brauzeringizda o'zbekcha ovoz yo'q, shuning uchun rus ovozida o'qilmoqda. Microsoft Edge'da o'zbekcha ovoz bor.", fallback: "Gemini ovozi hozir javob bermadi (kunlik bepul limit tugagan bo'lishi mumkin), shuning uchun brauzer ovozi ishlatilmoqda." },
    en: { loading: "⏳ Preparing voice…", speaking: "🔊 Reading…", stop: "⏹ Stop", hint: "Click to hear it read aloud", noUz: "", fallback: "Gemini voice did not respond (the free daily limit may be used up), so the browser voice is used." },
    ru: { loading: "⏳ Готовлю озвучку…", speaking: "🔊 Читаю…", stop: "⏹ Стоп", hint: "Нажмите, чтобы прослушать", noUz: "", fallback: "Голос Gemini сейчас не ответил (возможно, исчерпан бесплатный дневной лимит), поэтому используется голос браузера." },
  };

  var current = null; // element being read
  var bar = null;

  function lang() {
    var sel = document.getElementById("langSelect");
    var v = sel ? sel.value : document.documentElement.lang;
    return T[v] ? v : "uz";
  }

  function voiceFor(code) {
    var voices = synth.getVoices() || [];
    var match = function (v) { return String(v.lang || "").toLowerCase().replace("_", "-").indexOf(code) === 0; };
    var list = voices.filter(match);
    // Prefer natural/online voices when present.
    list.sort(function (a, b) {
      var na = /natural|online|google/i.test(a.name) ? 0 : 1;
      var nb = /natural|online|google/i.test(b.name) ? 0 : 1;
      return na - nb;
    });
    return list[0] || null;
  }

  // Uzbek Latin -> Cyrillic, so a Russian voice can read Uzbek when no Uzbek voice exists.
  function uzToCyr(text) {
    // Only plain Uzbek words are converted; technical tokens (HTTPS, AndroidManifest.xml, max-age=...) stay as they are.
    return text.replace(/[A-Za-z'ʻ‘’`][A-Za-z0-9'ʻ‘’`]*(?:[._=\/-]+[A-Za-z0-9'ʻ‘’`]+)*/g, function (w) {
      var plain = /^[A-Za-z'ʻ‘’`]+$/.test(w) && !/^[A-Z]{2,}$/.test(w) && !/[a-z][A-Z]/.test(w);
      return plain ? uzWord(w) : w;
    });
  }

  function uzWord(s) {
    s = s.replace(/^e/, "э").replace(/^E/, "Э");
    var pairs = [
      [/o['ʻ‘’`]/gi, "у"], [/g['ʻ‘’`]/gi, "г"], [/sh/gi, "ш"], [/ch/gi, "ч"], [/ng/gi, "нг"],
      [/yo/gi, "ё"], [/yu/gi, "ю"], [/ya/gi, "я"], [/ye/gi, "е"], [/ts/gi, "ц"],
    ];
    var out = s;
    pairs.forEach(function (p) { out = out.replace(p[0], p[1]); });
    var map = { a: "а", b: "б", d: "д", e: "е", f: "ф", g: "г", h: "х", i: "и", j: "ж", k: "к", l: "л", m: "м", n: "н", o: "о", p: "п", q: "к", r: "р", s: "с", t: "т", u: "у", v: "в", x: "х", y: "й", z: "з", c: "к", w: "в" };
    return out.replace(/[a-z]/gi, function (ch) {
      var low = ch.toLowerCase();
      var r = map[low] || ch;
      return ch === low ? r : r.toUpperCase();
    }).replace(/['ʻ‘’`]/g, "");
  }

  function clean(text) {
    return String(text || "")
      .replace(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}]/gu, " ")
      .replace(/[`*_#→]/g, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  function ensureBar() {
    if (bar) return bar;
    bar = document.createElement("div");
    bar.className = "speak-bar hidden";
    bar.setAttribute("role", "status");
    var label = document.createElement("span");
    label.className = "speak-label";
    var note = document.createElement("span");
    note.className = "speak-note";
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "speak-stop";
    btn.addEventListener("click", stop);
    bar.appendChild(label);
    bar.appendChild(note);
    bar.appendChild(btn);
    document.body.appendChild(bar);
    return bar;
  }

  function showBar(on, noteText, loading) {
    var b = ensureBar();
    var t = T[lang()];
    b.querySelector(".speak-label").textContent = loading ? t.loading : t.speaking;
    b.querySelector(".speak-stop").textContent = t.stop;
    var n = b.querySelector(".speak-note");
    n.textContent = noteText || "";
    n.classList.toggle("hidden", !noteText);
    b.classList.toggle("hidden", !on);
  }

  function clearCurrent() {
    if (current) current.classList.remove("speaking");
    current = null;
  }

  function stopAudio() {
    token++;
    pending = null;
    if (audio) { audio.pause(); audio = null; }
  }

  function isSpeaking() {
    return !!(pending || (audio && !audio.paused) || synth.speaking);
  }

  function stop() {
    stopAudio();
    synth.cancel();
    clearCurrent();
    showBar(false);
  }

  function speak(text, el) {
    stopAudio();
    synth.cancel();
    clearCurrent();
    var say = clean(text);
    if (!say) return;
    if (gemini) { speakGemini(say, el); return; }
    speakBrowser(say, el);
  }

  // Gemini voice (server /api/tts). Falls back to the browser voice on any error.
  // To start quickly, the first sentence is requested on its own and plays while the rest is prepared.
  var clipCache = {}; // "lang|text" -> Promise<blob URL>
  var clipOrder = [];

  function fetchClip(text, l) {
    var key = l + "|" + text;
    if (clipCache[key]) return clipCache[key];
    var p = fetch("/api/tts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: text, lang: l }),
    })
      .then(function (r) {
        if (!r.ok) throw new Error("tts " + r.status);
        return r.blob();
      })
      .then(function (blob) { return URL.createObjectURL(blob); });
    p.catch(function () { delete clipCache[key]; });
    clipCache[key] = p;
    clipOrder.push(key);
    while (clipOrder.length > 40) {
      var old = clipOrder.shift();
      var oldP = clipCache[old];
      delete clipCache[old];
      if (oldP) oldP.then(function (u) { URL.revokeObjectURL(u); }, function () {});
    }
    return p;
  }

  function splitForSpeech(text) {
    // Short texts go as one request: fewer calls (free quota) and one natural flow of speech.
    if (text.length <= 240) return [text];
    var parts = text.split(/([.!?…]\s+)/).reduce(function (acc, piece, idx) {
      if (idx % 2) acc[acc.length - 1] += piece; else acc.push(piece);
      return acc;
    }, []).filter(function (p) { return p.trim(); });
    var first = "";
    var i = 0;
    while (i < parts.length && (first.length < 30 || i === 0)) {
      if (first.length + parts[i].length > 160 && first) break;
      first += parts[i++];
    }
    var rest = parts.slice(i).join("").trim();
    return rest ? [first.trim(), rest] : [first.trim()];
  }

  function speakGemini(say, el) {
    var l = lang();
    var my = ++token;
    current = el || null;
    if (current) current.classList.add("speaking");
    showBar(true, "", true);
    pending = true;
    var chunks = splitForSpeech(say);
    var clips = chunks.map(function (c) { return fetchClip(c, l); }); // all requested at once

    function playAt(i) {
      if (my !== token) return;
      if (i >= clips.length) { pending = null; clearCurrent(); showBar(false); return; }
      clips[i].then(function (url) {
        if (my !== token) return;
        pending = null;
        audio = new Audio(url);
        audio.onended = function () { if (my === token) playAt(i + 1); };
        audio.onerror = function () { if (my === token) { clearCurrent(); showBar(false); } };
        showBar(true, "");
        return audio.play();
      }).catch(function () {
        if (my !== token) return;
        pending = null;
        clearCurrent();
        speakBrowser(chunks.slice(i).join(" "), el, T[lang()].fallback);
      });
    }
    playAt(0);
  }

  function speakBrowser(say, el, extraNote) {
    if (!hasBrowserVoice) { showBar(false); return; }
    var l = lang();
    var voice = voiceFor(l);
    var note = "";
    var u;
    if (l === "uz" && !voice) {
      var ru = voiceFor("ru");
      if (ru) {
        u = new SpeechSynthesisUtterance(uzToCyr(say));
        u.voice = ru;
        u.lang = "ru-RU";
      } else {
        u = new SpeechSynthesisUtterance(say);
        u.lang = LOCALE.uz;
      }
      note = T.uz.noUz;
    } else {
      u = new SpeechSynthesisUtterance(say);
      u.lang = LOCALE[l];
      if (voice) u.voice = voice;
    }
    u.rate = 0.95;
    current = el || null;
    if (current) current.classList.add("speaking");
    u.onend = u.onerror = function () {
      if (current === el) { clearCurrent(); showBar(false); }
    };
    if (extraNote) note = note ? extraNote + " " + note : extraNote;
    showBar(true, note);
    synth.speak(u);
  }

  function panelText(panel) {
    var parts = [];
    panel.querySelectorAll(".explain-row").forEach(function (row) {
      if (row.querySelector(".explain-evidence")) {
        var label = row.querySelector(".explain-label");
        var txt = row.querySelector(".explain-text");
        var clone = txt.cloneNode(true);
        var ev = clone.querySelector(".explain-evidence");
        if (ev) ev.remove();
        parts.push((label ? label.textContent : "") + ". " + clone.textContent);
      } else {
        parts.push(row.textContent.replace(/\n/g, ". "));
      }
    });
    return parts.join(". ");
  }

  // Hover hint on speakable sections. With Gemini on, resting the mouse on a section for a moment
  // starts preparing its audio, so a click right after plays (almost) at once.
  var hoverTimer = null;
  var prefetched = 0;
  document.addEventListener("mouseover", function (e) {
    var el = e.target.closest ? e.target.closest(SPEAKABLE) : null;
    if (!el) return;
    el.title = T[lang()].hint;
    clearTimeout(hoverTimer);
    if (!gemini || prefetched >= 10) return;
    hoverTimer = setTimeout(function () {
      var text = el.classList.contains("explain-row") && el.querySelector(".explain-evidence")
        ? panelText({ querySelectorAll: function () { return [el]; } })
        : el.textContent;
      var say = clean(text);
      if (!say) return;
      var l = lang();
      if (!clipCache[l + "|" + splitForSpeech(say)[0]]) prefetched++;
      fetchClip(splitForSpeech(say)[0], l).catch(function () {});
    }, 600);
  });
  document.addEventListener("mouseout", function (e) {
    var el = e.target.closest ? e.target.closest(SPEAKABLE) : null;
    if (el && !el.contains(e.relatedTarget)) clearTimeout(hoverTimer);
  });

  // Runs after explain.js's own handler (this script loads later), so the panel is already filled.
  document.addEventListener("click", function (e) {
    if (!e.target.closest) return;
    var btn = e.target.closest(".explain-btn");
    if (btn) {
      var card = btn.closest(".finding-card");
      var panel = card && card.querySelector(".explain-panel");
      if (panel && !panel.classList.contains("hidden")) {
        var title = card.querySelector(".finding-title");
        speak((title ? title.textContent + ". " : "") + panelText(panel), panel);
      } else {
        stop();
      }
      return;
    }
    if (e.target.closest("pre, a, button, select, input")) return;
    if (window.getSelection && String(window.getSelection()).length > 0) return; // user is selecting text
    var el = e.target.closest(SPEAKABLE);
    if (!el) return;
    if (el === current && isSpeaking()) { stop(); return; }
    var text = el.textContent;
    if (el.classList.contains("explain-row") && el.querySelector(".explain-evidence")) {
      text = panelText({ querySelectorAll: function () { return [el]; } });
    }
    speak(text, el);
  });

  // Stop reading when the language changes or results are re-rendered.
  document.addEventListener("change", function (e) {
    if (e.target && e.target.id === "langSelect") stop();
  });
  window.addEventListener("beforeunload", function () { synth.cancel(); });
  if (synth.onvoiceschanged !== undefined) synth.onvoiceschanged = function () {};
  synth.getVoices();

  fetch("/api/tts/status")
    .then(function (r) { return r.ok ? r.json() : { enabled: false }; })
    .then(function (d) { gemini = !!(d && d.enabled); })
    .catch(function () { gemini = false; });
})();
