import "@fontsource-variable/geist/wght.css";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import "./styles/app.css";
import App from "./App";
import { getRuntimeMode } from "./lib/bridge";
import { acceptDashboardCallback, leaveDashboard } from "./lib/webBridge";
import { applyChoice, readStoredChoice } from "./lib/theme";
import { applyTitlebar } from "./lib/titlebar";

applyChoice(readStoredChoice());
applyTitlebar();

async function start() {
  let loginFailed = false;
  if (getRuntimeMode() === "web") window.addEventListener("pagehide", leaveDashboard);
  if (getRuntimeMode() === "web" && window.location.hash) {
    try {
      const url = new URL(window.location.href);
      await acceptDashboardCallback(url, window.sessionStorage, () => {
        window.history.replaceState(null, "", url.pathname);
      });
    } catch {
      window.history.replaceState(null, "", window.location.pathname);
      loginFailed = true;
    }
  }
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <App loginFailed={loginFailed} />
    </StrictMode>,
  );
}

void start();
