(function () {
  var theme = localStorage.getItem("theme");
  if (theme === "sombre" || theme === "clair") {
    document.documentElement.setAttribute("data-theme", theme);
  }
})();
