// Тема оформления: «auto» — как в системе, «light» и «dark» — явный выбор.
// Подключается в <head> до стилей, чтобы тема применилась без вспышки
// светлого фона. Инлайн-скрипт нельзя: CSP панели разрешает только 'self'.
(function () {
  var KEY = "netmgr-theme";
  var media = window.matchMedia("(prefers-color-scheme: dark)");

  function stored() {
    try {
      return localStorage.getItem(KEY) || "auto";
    } catch (e) {
      return "auto";
    }
  }

  function apply(mode) {
    var dark = mode === "dark" || (mode === "auto" && media.matches);
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
    document.querySelectorAll("[data-theme-mode]").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-theme-mode") === mode);
    });
  }

  function choose(mode) {
    try {
      localStorage.setItem(KEY, mode);
    } catch (e) {
      /* без хранилища тема действует до перезагрузки */
    }
    apply(mode);
  }

  apply(stored());
  media.addEventListener("change", function () {
    if (stored() === "auto") apply("auto");
  });
  document.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest("[data-theme-mode]");
    if (b) choose(b.getAttribute("data-theme-mode"));
  });
  document.addEventListener("DOMContentLoaded", function () {
    apply(stored());
  });
})();
