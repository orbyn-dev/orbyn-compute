/* Set the theme before first paint so there is no flash. Keep in step with src/lib/theme.ts. */
(function () {
  var t = null;
  try {
    t = localStorage.getItem("orbyn-compute.theme");
  } catch (e) {}
  if (t !== "light" && t !== "dark" && t !== "dim") {
    t = "light";
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      var d = null;
      try {
        d = localStorage.getItem("orbyn-compute.dark-theme");
      } catch (e) {}
      t = d === "dim" ? "dim" : "dark";
    }
  }
  document.documentElement.setAttribute("data-theme", t);
})();
