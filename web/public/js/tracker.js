//open-source tracker: sort a table by a column, find a project across all groups
(function () {
  const num = (tr, k) => Number(tr.dataset[k]);
  const keys = {
    grade: (a, b) => num(a, "grade") - num(b, "grade") || num(b, "high") - num(a, "high"),
    name: (a, b) => a.dataset.name.localeCompare(b.dataset.name),
    high: (a, b) => num(b, "high") - num(a, "high"),
    crit: (a, b) => num(b, "crit") - num(a, "crit"),
  };
  for (const table of document.querySelectorAll("table[data-sortable]")) {
    const body = table.tBodies[0];
    for (const th of table.querySelectorAll("th[data-sort]")) {
      th.querySelector("button").addEventListener("click", () => {
        const k = th.dataset.sort;
        const asc = th.getAttribute("aria-sort") !== "ascending";
        for (const o of table.querySelectorAll("th[data-sort]")) o.setAttribute("aria-sort", "none");
        th.setAttribute("aria-sort", asc ? "ascending" : "descending");
        const rows = [...body.rows].sort(keys[k]);
        if (!asc) rows.reverse();
        for (const r of rows) body.appendChild(r);
      });
    }
  }
  const box = document.querySelector("[data-os-search]");
  if (!box) return;
  const none = document.querySelector("[data-os-none]");
  box.addEventListener("input", () => {
    const q = box.value.trim().toLowerCase();
    let any = false;
    for (const sec of document.querySelectorAll("[data-os-group]")) {
      let shown = 0;
      for (const tr of sec.querySelectorAll("tbody tr")) {
        const hit = !q || tr.dataset.name.includes(q);
        tr.hidden = !hit;
        if (hit) shown++;
      }
      sec.hidden = shown === 0;
      if (shown) any = true;
    }
    if (none) none.hidden = any;
  });
})();
