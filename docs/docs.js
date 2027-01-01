(function () {
  "use strict";

  var root = document.documentElement;
  var themeBtn = document.getElementById("theme-btn");
  var sizeBtn = document.getElementById("text-size-btn");
  var navBtn = document.getElementById("nav-btn");
  var docNav = document.getElementById("doc-nav");
  var headerInner = document.querySelector(".header-inner");
  var controls = document.querySelector(".controls");

  var sizes = ["16", "18", "20"];
  var sizeIdx = 0;

  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var isDark = root.getAttribute("data-theme") === "dark";
      if (isDark) {
        root.removeAttribute("data-theme");
        themeBtn.textContent = "Dark";
        themeBtn.setAttribute("aria-label", "Switch to dark theme");
      } else {
        root.setAttribute("data-theme", "dark");
        themeBtn.textContent = "Light";
        themeBtn.setAttribute("aria-label", "Switch to light theme");
      }
    });
  }

  if (sizeBtn) {
    sizeBtn.addEventListener("click", function () {
      sizeIdx = (sizeIdx + 1) % sizes.length;
      var nextSize = sizes[sizeIdx];
      if (nextSize === "16") {
        root.removeAttribute("data-text-size");
        sizeBtn.textContent = "A+";
      } else {
        root.setAttribute("data-text-size", nextSize);
        sizeBtn.textContent = nextSize + "px";
      }
    });
  }

  if (navBtn && docNav && controls && headerInner) {
    var mobileControls = document.createElement("div");
    mobileControls.className = "nav-controls";
    docNav.appendChild(mobileControls);

    var mobileQuery = window.matchMedia("(max-width: 820px)");
    function placeControls() {
      if (mobileQuery.matches) {
        mobileControls.appendChild(controls);
      } else {
        headerInner.appendChild(controls);
      }
    }
    placeControls();
    mobileQuery.addEventListener("change", placeControls);

    navBtn.addEventListener("click", function () {
      var open = docNav.classList.toggle("is-open");
      navBtn.setAttribute("aria-expanded", open ? "true" : "false");
      navBtn.setAttribute("aria-label", open ? "Close documentation menu" : "Open documentation menu");
    });

    docNav.addEventListener("click", function (event) {
      var target = event.target;
      if (target && typeof target.closest === "function" && target.closest("a") && docNav.classList.contains("is-open")) {
        docNav.classList.remove("is-open");
        navBtn.setAttribute("aria-expanded", "false");
        navBtn.setAttribute("aria-label", "Open documentation menu");
      }
    });
  }

  var copyButtons = document.querySelectorAll(".copy-btn");
  copyButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var wrap = btn.closest(".code-wrap");
      var pre = wrap ? wrap.querySelector("pre") : null;
      var text = btn.getAttribute("data-copy") || (pre ? pre.textContent || "" : "");
      if (!text || !navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
        return;
      }
      navigator.clipboard.writeText(text.trim()).then(function () {
        var orig = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(function () {
          btn.textContent = orig;
        }, 1500);
      });
    });
  });
})();
