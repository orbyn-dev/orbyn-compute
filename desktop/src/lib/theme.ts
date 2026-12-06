export const THEMES = ["light", "dark", "dim"] as const;
export type Theme = (typeof THEMES)[number];
export type ThemeChoice = Theme | "system";
export const CHOICES: readonly ThemeChoice[] = ["system", ...THEMES];
export type DarkTheme = "dark" | "dim";

export const THEME_KEY = "orbyn-compute.theme";
export const DARK_KEY = "orbyn-compute.dark-theme";
const DARK_QUERY = "(prefers-color-scheme: dark)";

export function isChoice(value: unknown): value is ThemeChoice {
  return typeof value === "string" && (CHOICES as readonly string[]).includes(value);
}

export function readStoredChoice(): ThemeChoice {
  try {
    const value = localStorage.getItem(THEME_KEY);
    return isChoice(value) ? value : "system";
  } catch {
    return "system";
  }
}

function storeChoice(choice: ThemeChoice): void {
  try {
    localStorage.setItem(THEME_KEY, choice);
  } catch {
    // Storage may be unavailable; preference remains for the current session.
  }
}

export function systemTheme(): "dark" | "light" {
  const dark =
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia(DARK_QUERY).matches;
  return dark ? "dark" : "light";
}

export function readDarkTheme(): DarkTheme {
  try {
    const value = localStorage.getItem(DARK_KEY);
    if (value === "dark" || value === "dim") return value;
    return localStorage.getItem(THEME_KEY) === "dim" ? "dim" : "dark";
  } catch {
    return "dark";
  }
}

export function setDarkTheme(theme: DarkTheme): void {
  try {
    localStorage.setItem(DARK_KEY, theme);
  } catch {
    // Storage may be unavailable; preference remains for the current session.
  }
  if (readStoredChoice() === "system") {
    applyChoice("system");
  }
}

export function resolveTheme(choice: ThemeChoice): Theme {
  if (choice !== "system") return choice;
  return systemTheme() === "dark" ? readDarkTheme() : "light";
}

export function applyChoice(choice: ThemeChoice): void {
  document.documentElement.dataset.theme = resolveTheme(choice);
}

export function chooseTheme(choice: ThemeChoice): void {
  storeChoice(choice);
  applyChoice(choice);
}

export function watchSystemTheme(): () => void {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return () => undefined;
  }
  const query = window.matchMedia(DARK_QUERY);
  const onChange = () => {
    if (readStoredChoice() === "system") {
      applyChoice("system");
    }
  };
  query.addEventListener("change", onChange);
  return () => query.removeEventListener("change", onChange);
}
