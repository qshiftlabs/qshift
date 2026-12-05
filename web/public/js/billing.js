//Team upgrade: Paddle.js overlay checkout, settings come from the button's data attributes
(function () {
  var started = false;
  function start(b) {
    if (started) return true;
    if (!window.Paddle || !window.Paddle.Checkout) return false;
    if (b.getAttribute("data-env") === "sandbox") window.Paddle.Environment.set("sandbox");
    window.Paddle.Initialize({ token: b.getAttribute("data-token") });
    started = true;
    return true;
  }
  var first = document.querySelector("[data-paddle-checkout]");
  if (first) start(first);
  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-paddle-checkout]");
    if (!b) return;
    if (!start(b)) {
      b.textContent = "Reload to try again";
      return;
    }
    window.Paddle.Checkout.open({
      items: [{ priceId: b.getAttribute("data-price"), quantity: 1 }],
      customer: { email: b.getAttribute("data-email") },
      customData: { workspace_id: b.getAttribute("data-workspace") },
      settings: { successUrl: b.getAttribute("data-success") },
    });
  });
})();
