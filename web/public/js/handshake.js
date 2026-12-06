import { flights, resultHtml } from "./handshake-calc.js";

var form = document.querySelector("[data-hs-form]");
var out = document.querySelector("[data-hs-out]");
if (form && out) {
  var redraw = function () {
    var v = new FormData(form);
    out.innerHTML = resultHtml(flights({
      kem: v.get("kem"),
      leaf: v.get("leaf"),
      ca: v.get("ca"),
      depth: Number(v.get("depth")),
      scts: Number(v.get("scts")),
      clientBase: Number(v.get("clientBase")),
      fallbackShare: v.get("fallbackShare") === "on",
      ocsp: v.get("ocsp") === "on",
    }));
  };
  form.addEventListener("input", redraw);
  form.addEventListener("change", redraw);
}
