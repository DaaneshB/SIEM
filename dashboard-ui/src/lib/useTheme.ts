import { useLayoutEffect, useState } from "react";

type Theme = "light" | "dark";
// Not "soc.theme": earlier versions stored the operating system's preference
// there on the first visit, so it does not say that anybody chose it.
const KEY = "soc.theme.chosen";

/**
 * Dark until the reader switches, then whatever they chose.
 *
 * localStorage is wrapped because it throws outright in a few privacy
 * configurations, and a theme preference is not worth a blank page.
 */
export function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    try {
      return localStorage.getItem(KEY) === "light" ? "light" : "dark";
    } catch {
      return "dark";
    }
  });

  useLayoutEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
  }, [theme]);

  const toggle = () => {
    const next = theme === "light" ? "dark" : "light";
    setTheme(next);
    try {
      localStorage.setItem(KEY, next);
    } catch {
      /* the switch still works for this session */
    }
  };
  return [theme, toggle];
}
