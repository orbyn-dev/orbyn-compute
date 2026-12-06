import "@fontsource-variable/geist/wght.css";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import "./styles/app.css";
import App from "./App";
import { applyChoice, readStoredChoice, watchSystemTheme } from "./lib/theme";
import { applyTitlebar } from "./lib/titlebar";

applyChoice(readStoredChoice());
watchSystemTheme();
applyTitlebar();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
