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
    document.querySelectorAll("[data-set-theme]").forEach(function (b) {
      b.addEventListener("click", function () {
        document.documentElement.dataset.theme = b.dataset.setTheme;
        try { localStorage.setItem("qshift-theme", b.dataset.setTheme); } catch (e) {}
        sync();
      });
    });
  });
})();
