"use strict";

// Demande une confirmation avant d'envoyer un formulaire marqué data-confirmer.
document.addEventListener("submit", function (event) {
  var message = event.target.getAttribute("data-confirmer");
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});

// Suit la vérification en cours sans recharger la page, puis affiche le résultat.
(function () {
  var bloc = document.getElementById("verification");
  if (!bloc || bloc.getAttribute("data-etat") !== "en_cours") {
    return;
  }
  var barre = document.getElementById("verif-barre");
  var etape = document.getElementById("verif-etape");
  var detail = document.getElementById("verif-detail");

  function suivre() {
    fetch("/verification/etat", { credentials: "same-origin", cache: "no-store" })
      .then(function (reponse) {
        if (!reponse.ok) {
          throw new Error("HTTP " + reponse.status);
        }
        return reponse.json();
      })
      .then(function (etat) {
        if (etat.status !== "en_cours") {
          window.location.reload();
          return;
        }
        barre.value = etat.percent;
        barre.textContent = etat.percent + " %";
        etape.textContent = etat.step;
        detail.textContent = etat.total ? "(" + etat.done + " / " + etat.total + ")" : "";
        window.setTimeout(suivre, 2000);
      })
      .catch(function () {
        window.setTimeout(suivre, 5000);
      });
  }

  window.setTimeout(suivre, 1500);
})();
