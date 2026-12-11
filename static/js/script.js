/* SecureGate front-end behaviour. No inline scripts are used (strict Content-Security-Policy). */
(function () {
  "use strict";
  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  /* Show / hide password */
  $$(".toggle-password").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var input = document.getElementById(btn.dataset.target);
      if (!input) { return; }
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.querySelector("i").className = show ? "fa-solid fa-eye-slash" : "fa-solid fa-eye";
    });
  });

  /* Password strength meter (mirrors the server-side policy in security/password.py) */
  var WEAK = ["password", "passw0rd", "qwerty", "123456", "letmein", "welcome", "iloveyou"];
  function evaluate(pw) {
    var rules = {
      length: pw.length >= 12,
      lower: /[a-z]/.test(pw),
      upper: /[A-Z]/.test(pw),
      digit: /\d/.test(pw),
      symbol: /[^A-Za-z0-9]/.test(pw)
    };
    var low = pw.toLowerCase();
    var predictable = WEAK.some(function (w) { return low.indexOf(w) !== -1; }) || /(.)\1{3,}/.test(pw);
    var classes = ["lower", "upper", "digit", "symbol"].filter(function (k) { return rules[k]; }).length;
    var points = 0;
    if (pw.length >= 12) { points += 1; }
    if (pw.length >= 16) { points += 1; }
    if (classes >= 3) { points += 1; }
    if (classes === 4 && pw.length >= 12 && !predictable) { points += 1; }
    if (predictable) { points = Math.min(points, 1); }
    return { rules: rules, level: pw ? Math.max(points, 1) : 0 };
  }
  var LABELS = ["type a password", "Weak", "Fair", "Good", "Strong"];
  $$("[data-strength-for]").forEach(function (box) {
    var input = document.getElementById(box.dataset.strengthFor);
    if (!input) { return; }
    var bar = $(".strength-bar", box), text = $(".strength-text", box);
    function update() {
      var r = evaluate(input.value);
      bar.dataset.level = r.level;
      text.textContent = LABELS[r.level];
      $$("[data-rule]", box).forEach(function (li) {
        var ok = r.rules[li.dataset.rule];
        li.classList.toggle("met", ok);
        li.querySelector("i").className = ok ? "fa-solid fa-circle-check" : "fa-regular fa-circle";
      });
    }
    input.addEventListener("input", update);
    update();
  });

  /* Progress bars (widths come from data attributes because inline styles are blocked by CSP) */
  $$("[data-width]").forEach(function (el) {
    window.requestAnimationFrame(function () { el.style.width = el.dataset.width + "%"; });
  });

  /* Mobile sidebar */
  var sidebar = $("#sidebar"), toggle = $("#sidebar-toggle");
  if (sidebar && toggle) {
    toggle.addEventListener("click", function () { sidebar.classList.toggle("open"); });
    document.addEventListener("click", function (e) {
      if (sidebar.classList.contains("open") && !sidebar.contains(e.target) && !toggle.contains(e.target)) {
        sidebar.classList.remove("open");
      }
    });
  }

  /* Confirmation before sensitive POST actions */
  $$("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      if (!window.confirm(form.dataset.confirm)) { e.preventDefault(); }
    });
  });

  /* Session countdown: sends the user to the login page when the idle timeout is reached */
  var timerEl = $("#session-timer"), seconds = parseInt(document.body.dataset.sessionTimeout || "0", 10);
  if (timerEl && seconds > 0) {
    var deadline = Date.now() + seconds * 1000;
    var tick = function () {
      var left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
      var m = Math.floor(left / 60), s = left % 60;
      timerEl.textContent = (m < 10 ? "0" : "") + m + ":" + (s < 10 ? "0" : "") + s;
      timerEl.parentElement.classList.toggle("warning", left <= 60);
      if (left === 0) {
        window.clearInterval(handle);
        window.location.href = document.body.dataset.loginUrl || "/login";
      }
    };
    var handle = window.setInterval(tick, 1000);
    tick();
  }

  /* Charts (Chart.js is loaded only on pages that need it) */
  function themeDefaults() {
    if (!window.Chart) { return false; }
    window.Chart.defaults.color = "#8196bb";
    window.Chart.defaults.borderColor = "rgba(23, 41, 75, .9)";
    window.Chart.defaults.font.family = "'IBM Plex Sans', system-ui, sans-serif";
    return true;
  }
  if (themeDefaults()) {
    var loginCanvas = $("#loginChart");
    if (loginCanvas) {
      var d = JSON.parse(loginCanvas.dataset.chart);
      new window.Chart(loginCanvas, {
        type: "bar",
        data: { labels: d.labels, datasets: [
          { label: "Successful", data: d.success, backgroundColor: "#2da8ff", borderRadius: 4 },
          { label: "Failed", data: d.failed, backgroundColor: "#ff5c7a", borderRadius: 4 }
        ] },
        options: { responsive: true, scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { grid: { display: false } } },
                   plugins: { legend: { position: "bottom" } } }
      });
    }
    var sevCanvas = $("#severityChart");
    if (sevCanvas) {
      var s = JSON.parse(sevCanvas.dataset.chart);
      new window.Chart(sevCanvas, {
        type: "doughnut",
        data: { labels: s.labels, datasets: [{ data: s.values, backgroundColor: ["#2da8ff", "#ffb84d", "#ff5c7a"], borderColor: "#0a1326", borderWidth: 3 }] },
        options: { cutout: "68%", plugins: { legend: { position: "bottom" } } }
      });
    }
  }

  /* Recovery codes: copy / download / print */
  var codesBox = $("#recovery-codes");
  if (codesBox) {
    var codesText = function () { return $$("code", codesBox).map(function (c) { return c.textContent; }).join("\n"); };
    var copyBtn = $("#copy-codes"), dlBtn = $("#download-codes"), printBtn = $("#print-codes");
    if (copyBtn) {
      copyBtn.addEventListener("click", function () {
        if (navigator.clipboard) {
          navigator.clipboard.writeText(codesText()).then(function () { copyBtn.textContent = "Copied"; });
        }
      });
    }
    if (dlBtn) {
      dlBtn.addEventListener("click", function () {
        var blob = new Blob(["SecureGate recovery codes (each works once)\n\n" + codesText() + "\n"], { type: "text/plain" });
        var a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "securegate-recovery-codes.txt";
        document.body.appendChild(a); a.click(); a.remove();
        window.setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
      });
    }
    if (printBtn) { printBtn.addEventListener("click", function () { window.print(); }); }
  }
})();
