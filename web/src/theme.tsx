import { createContext, useContext, useLayoutEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";

export type ThemeId = "macos" | "siem" | "dlp";

export const themeOptions: Array<{ id: ThemeId; label: string; description: string }> = [
  { id: "macos", label: "macOS 工作台", description: "浅色材质与系统蓝" },
  { id: "siem", label: "SIEM Midnight", description: "深色值守与高密度告警" },
  { id: "dlp", label: "DLP Evidence", description: "纸面审计与取证" }
];

const storageKey = "argus-theme";

type ThemeContextValue = {
  theme: ThemeId;
  setTheme: (theme: ThemeId) => void;
};

const ThemeContext = createContext<ThemeContextValue | null>(null);

function readTheme(): ThemeId {
  const stored = window.localStorage.getItem(storageKey);
  return themeOptions.some((option) => option.id === stored) ? (stored as ThemeId) : "macos";
}

function applyTheme(theme: ThemeId) {
  const root = document.documentElement;
  root.dataset.theme = theme;
  root.style.colorScheme = theme === "siem" ? "dark" : "light";
  window.localStorage.setItem(storageKey, theme);

  const themeColor = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
  if (themeColor) themeColor.content = theme === "siem" ? "#0f1115" : theme === "dlp" ? "#f3f1ed" : "#f5f5f7";
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<ThemeId>(readTheme);

  useLayoutEffect(() => {
    applyTheme(theme);
  }, [theme]);

  const value = useMemo(() => ({
    theme,
    setTheme: (nextTheme: ThemeId) => setTheme(nextTheme)
  }), [theme]);

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme() {
  const value = useContext(ThemeContext);
  if (!value) throw new Error("useTheme must be used inside ThemeProvider");
  return value;
}
