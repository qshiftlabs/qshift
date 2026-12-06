(function () {
  var q = new URLSearchParams(location.search).get("theme");
  var saved = null;
  try { saved = localStorage.getItem("qshift-theme"); } catch (e) {}
  var t = q === "light" || q === "dark" ? q : saved || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  document.documentElement.dataset.theme = t;
  function sync() {
    document.querySelectorAll("[data-set-theme]").forEach(function (b) {
      b.setAttribute("aria-pressed", String(b.dataset.setTheme === document.documentElement.dataset.theme));
    });
  }
  document.addEventListener("DOMContentLoaded", function () {
    sync();
    var bar = document.querySelector(".topbar");
    if (bar) {
      var onScroll = function () { bar.classList.toggle("scrolled", scrollY > 4); };
      addEventListener("scroll", onScroll, { passive: true });
      onScroll();
    }
    //mark the menu link of the page we are on
    var here = location.pathname;
    document.querySelectorAll(".bar nav a").forEach(function (a) {
      var p = a.getAttribute("href");
      if (p && p !== "/" && (here === p || here.indexOf(p + "/") === 0)) a.setAttribute("aria-current", "page");
    });
    document.querySelectorAll("[data-set-theme]").forEach(function (b) {
      b.addEventListener("click", function () {
        document.documentElement.dataset.theme = b.dataset.setTheme;
        try { localStorage.setItem("qshift-theme", b.dataset.setTheme); } catch (e) {}
        sync();
      });
    });
  });
})();
