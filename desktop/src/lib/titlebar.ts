import { isTauriRuntime } from "./bridge";

export function isMacShell(
  target: { userAgent?: string; platform?: string } = typeof navigator === "undefined"
    ? {}
    : navigator,
): boolean {
  return isTauriRuntime() && /Mac/i.test(`${target.platform ?? ""} ${target.userAgent ?? ""}`);
}

export function applyTitlebar(doc: Document = document, mac: boolean = isMacShell()): void {
  if (!mac || doc.querySelector(".titlebar")) return;
  doc.documentElement.setAttribute("data-titlebar", "overlay");
  const strip = doc.createElement("div");
  strip.className = "titlebar";
  strip.setAttribute("data-tauri-drag-region", "");
  strip.setAttribute("aria-hidden", "true");
  doc.body.prepend(strip);
}
