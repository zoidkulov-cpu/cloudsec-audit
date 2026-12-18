// "Digital rain" background drawn on a canvas behind the page.
// Pauses when the tab is hidden, and stays still for users who prefer reduced motion.
(function () {
  var canvas = document.getElementById("matrixBg");
  if (!canvas || !canvas.getContext) return;
  var ctx = canvas.getContext("2d");
  var root = document.documentElement;
  var reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  var CHARS = "アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワン日山乃ナ0123456789<>?*=+:";
  var FONT_SIZE = 18;
  var FRAME_MS = 55;
  var columns = 0;
  var drops = [];
  var speeds = [];
  var width = 0;
  var height = 0;
  var dpr = 1;
  var last = 0;
  var running = true;

  function isDark() {
    return root.getAttribute("data-theme") === "dark";
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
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
    clear();
  }

  function clear() {
    ctx.fillStyle = isDark() ? "#020603" : "#f6f7fb";
    ctx.fillRect(0, 0, width, height);
  }

  function frame() {
    var dark = isDark();
    // Fade the previous frame to leave trails.
    ctx.fillStyle = dark ? "rgba(2, 6, 3, 0.09)" : "rgba(246, 247, 251, 0.14)";
    ctx.fillRect(0, 0, width, height);
    ctx.font = FONT_SIZE + "px 'JetBrains Mono', monospace";
    ctx.textBaseline = "top";

    for (var i = 0; i < columns; i++) {
      var y = Math.floor(drops[i]) * FONT_SIZE;
      if (y >= 0) {
        var ch = CHARS.charAt(Math.floor(Math.random() * CHARS.length));
        var x = i * FONT_SIZE;
        // Bright head with a soft glow, the rest is drawn by the fading trail.
        if (dark) {
          ctx.shadowColor = "#00ff66";
          ctx.shadowBlur = 8;
          ctx.fillStyle = Math.random() > 0.92 ? "#d8ffe4" : "#22ff77";
        } else {
          ctx.shadowBlur = 0;
          ctx.fillStyle = "rgba(5, 150, 105, 0.55)";
        }
        ctx.fillText(ch, x, y);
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

  function start() {
    if (running || reduceMotion) return;
    running = true;
    window.requestAnimationFrame(loop);
  }

  function stop() {
    running = false;
  }

  window.addEventListener("resize", resize);
  document.addEventListener("visibilitychange", function () {
    if (document.hidden) stop();
    else if (root.getAttribute("data-matrix") !== "off") start();
  });

  // Repaint the base colour when the theme changes.
  new MutationObserver(function (m) {
    m.forEach(function (r) {
      if (r.attributeName === "data-theme") clear();
      if (r.attributeName === "data-matrix") {
        if (root.getAttribute("data-matrix") === "off") stop();
        else start();
      }
    });
  }).observe(root, { attributes: true, attributeFilter: ["data-theme", "data-matrix"] });

  resize();
  if (reduceMotion) {
    running = false;
    for (var k = 0; k < 40; k++) frame(); // one still frame
  } else if (root.getAttribute("data-matrix") === "off") {
    running = false;
  } else {
    window.requestAnimationFrame(loop);
  }
})();
