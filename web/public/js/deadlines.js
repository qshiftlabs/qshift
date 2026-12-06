//show the dates of one country or of the vendors; empty years are hidden too
var bar = document.querySelector("[data-dl-filter]");
if (bar) {
  bar.addEventListener("click", function (e) {
    var b = e.target.closest("button[data-dl-group]");
    if (!b) return;
    var g = b.getAttribute("data-dl-group");
    bar.querySelectorAll("button").forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
    document.querySelectorAll(".dl-item").forEach(function (li) {
      li.hidden = !!g && li.getAttribute("data-dl-group") !== g;
    });
    document.querySelectorAll(".dl-year").forEach(function (y) {
      y.hidden = !y.querySelector(".dl-item:not([hidden])");
    });
  });
}
