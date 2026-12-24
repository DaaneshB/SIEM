import { useEffect, useState } from "react";

type Theme = "light" | "dark";
const KEY = "soc.theme";

/**
 * Light/dark, remembered.
 *
 * Falls back to the OS preference rather than picking one, so the first
 * load matches the rest of the machine. localStorage is wrapped because it
 * throws outright in a few privacy configurations, and a theme preference
 * is not worth a blank page.
 */
export function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    try {
      const saved = localStorage.getItem(KEY);
      if (saved === "light" || saved === "dark") return saved;
    } catch {
      /* unavailable; fall through to the OS preference */
    }
    return window.matchMedia?.("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  });

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    try {
      localStorage.setItem(KEY, theme);
    } catch {
      /* the toggle still works for this session */
    }
  }, [theme]);

  return [theme, () => setTheme((t) => (t === "light" ? "dark" : "light"))];
}
