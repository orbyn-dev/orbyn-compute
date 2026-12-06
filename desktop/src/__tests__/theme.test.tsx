import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import {
  DARK_KEY,
  THEME_KEY,
  applyChoice,
  chooseTheme,
  readStoredChoice,
  resolveTheme,
  setDarkTheme,
  watchSystemTheme,
} from "../lib/theme";
import { makeMockBridge } from "./fixtures";

function mockMatchMedia(initialDark: boolean) {
  let dark = initialDark;
  const listeners = new Set<() => void>();
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches: query.includes("dark") ? dark : false,
      media: query,
      addEventListener: (_: string, cb: () => void) => listeners.add(cb),
      removeEventListener: (_: string, cb: () => void) => listeners.delete(cb),
    })),
  });
  return {
    setDark(next: boolean) {
      dark = next;
      for (const cb of listeners) cb();
    },
  };
}

describe("theme switching across Light, Dark, Dim, and System", () => {
  it("resolves Light, Dark, Dim, and System choices and reacts to OS media changes", () => {
    const media = mockMatchMedia(false);

    expect(readStoredChoice()).toBe("system");
    applyChoice("system");
    expect(document.documentElement.dataset.theme).toBe("light");

    chooseTheme("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(localStorage.getItem(THEME_KEY)).toBe("dark");

    chooseTheme("dim");
    expect(document.documentElement.dataset.theme).toBe("dim");
    expect(localStorage.getItem(THEME_KEY)).toBe("dim");

    chooseTheme("light");
    expect(document.documentElement.dataset.theme).toBe("light");

    chooseTheme("system");
    setDarkTheme("dim");
    expect(localStorage.getItem(DARK_KEY)).toBe("dim");

    const unwatch = watchSystemTheme();
    media.setDark(true);
    expect(document.documentElement.dataset.theme).toBe("dim");

    setDarkTheme("dark");
    expect(resolveTheme("system")).toBe("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");

    media.setDark(false);
    expect(document.documentElement.dataset.theme).toBe("light");
    unwatch();
  });

  it("switches Light, Dark, Dim, and System from Settings -> Appearance", async () => {
    mockMatchMedia(true);
    const bridgeApi = makeMockBridge();
    render(<App bridgeApi={bridgeApi} />);

    await userEvent.click(screen.getByRole("button", { name: /^Settings$/i }));
    const appearanceBtn = screen.getByRole("button", { name: "Appearance" });
    await userEvent.click(appearanceBtn);
    expect(appearanceBtn).toHaveAttribute("aria-current", "true");

    const themeGroup = screen.getByRole("group", { name: "Theme" });
    await userEvent.click(within(themeGroup).getByRole("button", { name: "Light" }));
    expect(document.documentElement.dataset.theme).toBe("light");

    await userEvent.click(within(themeGroup).getByRole("button", { name: "Dark" }));
    expect(document.documentElement.dataset.theme).toBe("dark");

    await userEvent.click(within(themeGroup).getByRole("button", { name: "Dim" }));
    expect(document.documentElement.dataset.theme).toBe("dim");

    const darkPaletteGroup = screen.getByRole("group", { name: "System dark palette" });
    await userEvent.click(within(darkPaletteGroup).getByRole("button", { name: "Dim" }));
    await userEvent.click(within(themeGroup).getByRole("button", { name: "System" }));
    expect(document.documentElement.dataset.theme).toBe("dim");
  });
});
