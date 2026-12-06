export const NOTIFICATIONS_KEY = "orbyn-compute.notifications";

export function readNotificationsEnabled(): boolean {
  try {
    const raw = localStorage.getItem(NOTIFICATIONS_KEY);
    if (raw === null) return true;
    return raw !== "false";
  } catch {
    return true;
  }
}

export function writeNotificationsEnabled(enabled: boolean): void {
  try {
    localStorage.setItem(NOTIFICATIONS_KEY, enabled ? "true" : "false");
  } catch {
    // Ignore storage failures in restricted environments.
  }
}

export function requestBrowserNotificationPermission(): void {
  try {
    if (
      typeof window !== "undefined" &&
      "Notification" in window &&
      typeof window.Notification?.requestPermission === "function" &&
      window.Notification.permission === "default"
    ) {
      void window.Notification.requestPermission();
    }
  } catch {
    // Ignore unsupported Notification APIs.
  }
}

export function emitOsNotification(title: string, body: string): void {
  try {
    if (
      typeof window !== "undefined" &&
      "Notification" in window &&
      window.Notification?.permission === "granted"
    ) {
      new window.Notification(title, { body });
    }
  } catch {
    // Ignore notification delivery errors.
  }
}
