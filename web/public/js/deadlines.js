//show the dates of one country or of the vendors; empty years are hidden too
var bar = document.querySelector("[data-dl-filter]");
if (bar) {
  bar.addEventListener("click", function (e) {
    var b = e.target.closest("button[data-dl-group]");
    if (!b) return;
    var g = b.getAttribute("data-dl-group");
    bar.querySelectorAll("button").forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
    var shown = 0;
    document.querySelectorAll(".tl-item").forEach(function (li) {
      li.hidden = !!g && li.getAttribute("data-dl-group") !== g;
      if (!li.hidden) shown++;
    });
    document.querySelectorAll(".tl-year").forEach(function (y) {
      y.hidden = !y.querySelector(".tl-item:not([hidden])");
    });
    var today = document.querySelector(".tl-today");
    if (today) today.hidden = !!g;
    var count = document.querySelector("[data-dl-count]");
    if (count) count.textContent = shown + " of " + document.querySelectorAll(".tl-item").length + " dates";
  });
}
