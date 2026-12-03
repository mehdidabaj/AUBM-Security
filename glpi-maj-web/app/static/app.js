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

// Tri des tableaux : un clic sur un en-tête trie la colonne (croissant puis décroissant).
// Valeur triée : attribut data-tri de la cellule s'il existe, sinon son texte. Dates jj/mm/aaaa,
// nombres et numéros de version (157.0.8103.60) sont comparés comme tels ; les cellules vides à la fin.
(function () {
  var DATE = /^(\d{2})\/(\d{2})\/(\d{4})(?:\s+(\d{2}):(\d{2}))?/;
  var VIDE = /^(—|-|)$/;

  function valeur(cellule) {
    if (!cellule) {
      return "";
    }
    var texte = cellule.hasAttribute("data-tri") ? cellule.getAttribute("data-tri") : cellule.textContent;
    texte = texte.replace(/\s+/g, " ").trim();
    var date = DATE.exec(texte);
    if (date) {
      return date[3] + date[2] + date[1] + (date[4] || "00") + (date[5] || "00");
    }
    return texte;
  }

  function comparer(a, b) {
    var videA = VIDE.test(a);
    var videB = VIDE.test(b);
    if (videA || videB) {
      return videA === videB ? 0 : (videA ? 1 : -1);
    }
    return a.localeCompare(b, "fr", { numeric: true, sensitivity: "base" });
  }

  function trier(tableau, colonne, entete) {
    var corps = tableau.tBodies[0];
    if (!corps) {
      return;
    }
    var croissant = entete.getAttribute("aria-sort") !== "ascending";
    Array.prototype.forEach.call(tableau.tHead.rows[0].cells, function (cellule) {
      cellule.removeAttribute("aria-sort");
    });
    entete.setAttribute("aria-sort", croissant ? "ascending" : "descending");
    var lignes = Array.prototype.slice.call(corps.rows).map(function (ligne, position) {
      return { ligne: ligne, cle: valeur(ligne.cells[colonne]), position: position };
    });
    lignes.sort(function (x, y) {
      var resultat = comparer(x.cle, y.cle);
      if (VIDE.test(x.cle) || VIDE.test(y.cle)) {
        return resultat || x.position - y.position;
      }
      return (croissant ? resultat : -resultat) || x.position - y.position;
    });
    lignes.forEach(function (item) {
      corps.appendChild(item.ligne);
    });
  }

  Array.prototype.forEach.call(document.querySelectorAll("table.tableau"), function (tableau) {
    if (tableau.classList.contains("sans-tri") || !tableau.tHead || !tableau.tBodies[0] || tableau.tBodies[0].rows.length < 2) {
      return;
    }
    Array.prototype.forEach.call(tableau.tHead.rows[0].cells, function (entete, colonne) {
      if (entete.classList.contains("sans-tri") || entete.colSpan > 1) {
        return;
      }
      var bouton = document.createElement("button");
      bouton.type = "button";
      bouton.className = "tri";
      bouton.title = "Trier par « " + entete.textContent.trim() + " »";
      while (entete.firstChild) {
        bouton.appendChild(entete.firstChild);
      }
      entete.appendChild(bouton);
      bouton.addEventListener("click", function () {
        trier(tableau, colonne, entete);
      });
    });
  });
})();
