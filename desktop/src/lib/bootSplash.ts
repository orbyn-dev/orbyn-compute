const SPLASH_MS = 250;
const BOOT_GUARD_MS = 800;

export function endBoot(): void {
  const boot = document.getElementById("boot");
  if (!boot) return;
  document.getElementById("root")?.removeAttribute("aria-busy");
  const leave = () => {
    document.documentElement.dataset.booted = "";
    boot.addEventListener("transitionend", () => boot.remove(), { once: true });
    window.setTimeout(() => boot.remove(), BOOT_GUARD_MS);
  };
  const shownAt = Number(document.documentElement.dataset.bootShown ?? Date.now());
  const hold = SPLASH_MS - (Date.now() - shownAt);
  if (hold > 0) {
    window.setTimeout(leave, hold);
  } else {
    leave();
  }
}
