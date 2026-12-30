// The two themes. Vermilion is the light one, Night the dark one. Colours live
// in styles.css as custom properties on <html data-theme>; the 3D scene reads
// the same properties. With no choice made, the app follows the system.

import { syncTheme } from "./scene/gl";

export type Theme = "vermilion" | "night";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

const KEY = "argus.theme";
const dark = () => matchMedia("(prefers-color-scheme: dark)").matches;

function stored(): Theme | null {
  try {
    const v = localStorage.getItem(KEY);
    return v === "vermilion" || v === "night" ? v : null;
  } catch {
    return null;
  }
}

export const currentTheme = (): Theme => stored() ?? (dark() ? "night" : "vermilion");

export function applyTheme(t: Theme = currentTheme()): void {
  document.documentElement.dataset.theme = t;
  syncTheme();
}

export function chooseTheme(t: Theme): void {
  try { localStorage.setItem(KEY, t); } catch { /* the choice just won't be remembered */ }
  applyTheme(t);
}

export function followSystem(changed: () => void): () => void {
  const q = matchMedia("(prefers-color-scheme: dark)"), f = () => { if (!stored()) { applyTheme(); changed(); } };
  q.addEventListener("change", f);
  return () => q.removeEventListener("change", f);
}
