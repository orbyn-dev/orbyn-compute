/* Window starts hidden until first markup/CSS is ready; Rust shell also shows it after fallback timeout. */
(function () {
  document.documentElement.dataset.bootShown = String(Date.now());
  var internals = window.__TAURI_INTERNALS__;
  if (!internals || typeof internals.invoke !== "function") return;
  var background = getComputedStyle(document.documentElement).backgroundColor;
  internals.invoke("show_window", { background: background }).catch(function () {});
})();
