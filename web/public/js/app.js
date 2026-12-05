document.addEventListener("click", function (e) {
  var copy = e.target.closest("[data-copy]");
  if (copy) {
    var text = copy.getAttribute("data-copy");
    var done = function () {
      var old = copy.textContent;
      copy.textContent = "Copied";
      setTimeout(function () { copy.textContent = old; }, 1500);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done);
    } else {
      //plain http test server: fall back to a hidden textarea
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.className = "sr-only";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      done();
    }
    return;
  }
  if (e.target.closest("[data-print]")) window.print();
});

//forms with data-confirm ask first in the site's own dialog; the confirm button is named after the action
var askBox;
function ask(form) {
  if (!askBox) {
    askBox = document.createElement("dialog");
    askBox.className = "ask";
    askBox.setAttribute("aria-labelledby", "ask-text");
    askBox.innerHTML = '<form method="dialog"><p id="ask-text"></p><div class="btns"><button class="btn" value="no" autofocus></button><button class="btn" value="yes"></button></div></form>';
    document.body.appendChild(askBox);
    askBox.addEventListener("click", function (e) { if (e.target === askBox) askBox.close("no"); });
  }
  var submit = form.querySelector('[type="submit"]');
  var buttons = askBox.querySelectorAll("button");
  askBox.querySelector("p").textContent = form.getAttribute("data-confirm");
  buttons[0].textContent = form.getAttribute("data-no") || "Cancel";
  buttons[1].textContent = form.getAttribute("data-ok") || (submit ? submit.textContent.trim() : "Continue");
  buttons[1].className = "btn " + (submit && submit.classList.contains("danger") ? "danger solid" : "pri");
  askBox.returnValue = "";
  askBox.onclose = function () {
    if (askBox.returnValue === "yes") {
      form.setAttribute("data-asked", "");
      form.submit();
    }
  };
  askBox.showModal();
}

document.addEventListener("submit", function (e) {
  var form = e.target;
  var msg = form.getAttribute("data-confirm");
  if (!msg || form.hasAttribute("data-asked")) return;
  e.preventDefault();
  if (typeof HTMLDialogElement === "function") ask(form);
  else if (confirm(msg)) form.submit();
});
