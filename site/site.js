/* Keyfold site enhancements. Every page works without this file. */
(function () {
  "use strict";

  var doc = document;

  // Opened straight from disk there is no web server to resolve "en/" to "en/index.html".
  if (location.protocol === "file:") {
    doc.querySelectorAll("a[href]").forEach(function (link) {
      var href = link.getAttribute("href");
      if (/^(\.\.?\/|[\w-]+\/)*(#.*)?$/.test(href) && href.charAt(0) !== "#") {
        link.setAttribute("href", href.replace(/(#.*)?$/, "index.html$1"));
      }
    });
  }

  // Remember an explicit language choice; the default-language pages read it before first paint.
  doc.querySelectorAll("a[data-lang]").forEach(function (link) {
    link.addEventListener("click", function () {
      try {
        localStorage.setItem("kf-lang", link.getAttribute("data-lang"));
      } catch (e) {
        /* storage unavailable: the link still navigates */
      }
    });
  });

  // Close the language menu on outside click or Escape.
  var menu = doc.querySelector(".lang-menu");
  if (menu) {
    doc.addEventListener("click", function (event) {
      if (menu.open && !menu.contains(event.target)) menu.open = false;
    });
    doc.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && menu.open) {
        menu.open = false;
        menu.querySelector("summary").focus();
      }
    });
  }

  // Copy a SHA-256 checksum.
  doc.querySelectorAll(".copy-btn").forEach(function (button) {
    var label = button.querySelector("span");
    var idle = label ? label.textContent : "";
    var timer = 0;
    button.addEventListener("click", function () {
      var value = button.getAttribute("data-copy") || "";
      if (!navigator.clipboard) return;
      navigator.clipboard.writeText(value).then(function () {
        button.classList.add("is-copied");
        if (label) label.textContent = button.getAttribute("data-copied") || idle;
        clearTimeout(timer);
        timer = setTimeout(function () {
          button.classList.remove("is-copied");
          if (label) label.textContent = idle;
        }, 1600);
      });
    });
  });

  // Point out the download that matches the visitor's device.
  var ua = navigator.userAgent || "";
  var platform = null;
  if (/Android/i.test(ua)) platform = "android";
  else if (/iPhone|iPad|iPod/i.test(ua) || (/Macintosh/i.test(ua) && navigator.maxTouchPoints > 1)) platform = "ios";
  else if (/Windows/i.test(ua)) platform = "windows";
  else if (/Macintosh|Mac OS X/i.test(ua)) platform = "macos";
  var card = platform && doc.querySelector('[data-platform="' + platform + '"]');
  if (card) {
    card.classList.add("is-current");
    var badge = card.querySelector(".device-badge");
    if (badge) badge.hidden = false;
  }

  // Highlight the section currently in view in the header navigation.
  var navLinks = {};
  doc.querySelectorAll('.site-nav a[href^="#"]').forEach(function (link) {
    navLinks[link.getAttribute("href").slice(1)] = link;
  });
  var ids = Object.keys(navLinks);
  if (ids.length && "IntersectionObserver" in window) {
    var observer = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (!entry.isIntersecting) return;
          ids.forEach(function (id) {
            if (id === entry.target.id) navLinks[id].setAttribute("aria-current", "true");
            else navLinks[id].removeAttribute("aria-current");
          });
        });
      },
      { rootMargin: "-45% 0px -50% 0px" }
    );
    ids.forEach(function (id) {
      var section = doc.getElementById(id);
      if (section) observer.observe(section);
    });
  }
})();
