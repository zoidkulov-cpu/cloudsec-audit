// "Digital rain" background drawn on a canvas behind the page.
// Runs only while the page is in active scan mode (data-matrix="on" on <html>),
// pauses in hidden tabs, and draws a still frame for users who prefer reduced motion.
(function () {
  var canvas = document.getElementById("matrixBg");
  if (!canvas || !canvas.getContext) return;
  var ctx = canvas.getContext("2d");
  var root = document.documentElement;
  var reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  var CHARS = "アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワン日山乃ナ0123456789<>?*=+:";
  var FONT_SIZE = 18;
  var FRAME_MS = 55;
  var BG = "#020603";
  var columns = 0;
  var drops = [];
  var speeds = [];
  var width = 0;
  var height = 0;
  var last = 0;
  var running = false;

  function isOn() {
    return root.getAttribute("data-matrix") === "on";
  }

  function resize() {
    if (!isOn()) {
      // Keep the canvas empty and zero-sized while it is not in use.
      canvas.width = 0;
      canvas.height = 0;
      return;
    }
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    canvas.style.width = width + "px";
    canvas.style.height = height + "px";
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var newCols = Math.ceil(width / FONT_SIZE);
    for (var i = columns; i < newCols; i++) {
      drops[i] = Math.floor(Math.random() * -(height / FONT_SIZE));
      speeds[i] = 0.6 + Math.random() * 0.8;
    }
    columns = newCols;
    ctx.fillStyle = BG;
    ctx.fillRect(0, 0, width, height);
  }

  function frame() {
    // Fade the previous frame to leave trails.
    ctx.fillStyle = "rgba(2, 6, 3, 0.09)";
    ctx.fillRect(0, 0, width, height);
    ctx.font = FONT_SIZE + "px 'JetBrains Mono', monospace";
    ctx.textBaseline = "top";
    ctx.shadowColor = "#00ff66";
    ctx.shadowBlur = 8;
    for (var i = 0; i < columns; i++) {
      var y = Math.floor(drops[i]) * FONT_SIZE;
      if (y >= 0) {
        ctx.fillStyle = Math.random() > 0.92 ? "#d8ffe4" : "#22ff77";
        ctx.fillText(CHARS.charAt(Math.floor(Math.random() * CHARS.length)), i * FONT_SIZE, y);
      }
      drops[i] += speeds[i];
      if (y > height && Math.random() > 0.975) {
        drops[i] = Math.floor(Math.random() * -20);
        speeds[i] = 0.6 + Math.random() * 0.8;
      }
    }
    ctx.shadowBlur = 0;
  }

  function loop(ts) {
    if (!running) return;
    if (ts - last >= FRAME_MS) {
      last = ts;
      frame();
    }
    window.requestAnimationFrame(loop);
  }

  function update() {
    var want = isOn() && !document.hidden;
    if (isOn() && canvas.width === 0) resize();
    if (!isOn()) resize();
    if (want && reduceMotion) {
      for (var k = 0; k < 40; k++) frame(); // one still frame
      return;
    }
    if (want && !running) {
      running = true;
      window.requestAnimationFrame(loop);
    } else if (!want) {
      running = false;
    }
  }

  window.addEventListener("resize", resize);
  document.addEventListener("visibilitychange", update);
  new MutationObserver(update).observe(root, { attributes: true, attributeFilter: ["data-matrix"] });

  resize();
  update();
})();
