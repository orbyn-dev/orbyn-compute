import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach } from "vitest";

beforeEach(() => {
  if (typeof document === "undefined") return;
  const instant = userEvent.setup({ delay: null });
  for (const name of Object.keys(instant) as (keyof typeof instant)[]) {
    if (name !== "setup") {
      (userEvent as unknown as Record<string, unknown>)[name] = instant[name];
    }
  }
});

afterEach(() => {
  cleanup();
  if (typeof localStorage !== "undefined") localStorage.clear();
  if (typeof document !== "undefined") {
    document.documentElement.removeAttribute("data-theme");
    document.documentElement.removeAttribute("data-titlebar");
    document.documentElement.removeAttribute("data-booted");
  }
});
