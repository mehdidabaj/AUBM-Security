(function () {
  var racine = document.documentElement;
  var bouton = document.getElementById("theme");
  if (bouton) {
    bouton.addEventListener("click", function () {
      var suivant = racine.getAttribute("data-theme") === "sombre" ? "clair" : "sombre";
      racine.setAttribute("data-theme", suivant);
      localStorage.setItem("theme", suivant);
    });
  }
  var menu = document.getElementById("menu");
  if (menu) {
    menu.addEventListener("click", function () {
      document.body.classList.toggle("menu-ouvert");
    });
  }
  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement)) {
      return;
    }
    var message = form.getAttribute("data-confirm");
    if (message && !window.confirm(message)) {
      event.preventDefault();
    }
  });
  document.body.addEventListener("htmx:sendError", function () {
    montrer("La requête n'a pas abouti. Réessayer.");
  });
  document.body.addEventListener("htmx:timeout", function () {
    montrer("Délai dépassé. Réessayer.");
  });

  function montrer(texte) {
    var zone = document.getElementById("toasts");
    if (!zone) {
      return;
    }
    var item = document.createElement("p");
    item.className = "toast";
    item.setAttribute("role", "status");
    item.textContent = texte;
    zone.appendChild(item);
  }
})();
