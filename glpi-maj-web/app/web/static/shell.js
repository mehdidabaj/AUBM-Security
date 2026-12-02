(function () {
  if (window.htmx) {
    window.htmx.config.timeout = 10000;
  }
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
  document.addEventListener("click", function (event) {
    var bouton = event.target.closest("[data-copier]");
    if (!bouton) {
      return;
    }
    var zone = document.getElementById(bouton.getAttribute("data-copier"));
    if (!zone || !navigator.clipboard) {
      return;
    }
    navigator.clipboard.writeText(zone.textContent || "");
  });
  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement)) {
      return;
    }
    if (form.dataset.envoi === "1") {
      event.preventDefault();
      return;
    }
    var message = form.getAttribute("data-confirm");
    if (message && !window.confirm(message)) {
      event.preventDefault();
      return;
    }
    form.dataset.envoi = "1";
    var bouton = form.querySelector("button[type=submit]");
    if (bouton) {
      bouton.disabled = true;
    }
  });
  document.body.addEventListener("htmx:sendError", function (event) {
    if (sondage(event)) {
      return;
    }
    montrer("La requête n'a pas abouti. Réessayer.");
  });
  document.body.addEventListener("htmx:timeout", function (event) {
    if (sondage(event)) {
      return;
    }
    montrer("Délai dépassé. Réessayer.");
  });

  function sondage(event) {
    var elt = event.target;
    if (event.detail && event.detail.elt) {
      elt = event.detail.elt;
    }
    if (!elt || !elt.getAttribute) {
      return false;
    }
    var trigger = elt.getAttribute("hx-trigger") || "";
    if (trigger.indexOf("every") !== -1) {
      return true;
    }
    // Rechargement du tableau de bord après une vérification : pas un clic utilisateur.
    return (elt.getAttribute("hx-target") || "") === ".content";
  }

  function montrer(texte) {
    var zone = document.getElementById("toasts");
    if (!zone) {
      return;
    }
    zone.textContent = "";
    var item = document.createElement("p");
    item.className = "toast";
    item.setAttribute("role", "status");
    item.textContent = texte;
    zone.appendChild(item);
    window.setTimeout(function () {
      if (item.parentNode) {
        item.parentNode.removeChild(item);
      }
    }, 6000);
  }
})();
