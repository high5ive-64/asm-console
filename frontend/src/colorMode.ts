import { useEffect, useState } from "react";

export type Mode = "auto" | "light" | "dark";

/** Classic's light / dark / auto, kept in localStorage and on <html data-theme> (Emerald, Violet and Amber have no Auto: dark unless light is chosen, #201). */
export function useColorMode(): [Mode, (m: Mode | ((m: Mode) => Mode)) => void] {
  const [mode, setMode] = useState<Mode>(() => (localStorage.getItem("asm-theme") as Mode | null) || "auto");
  useEffect(() => {
    const el = document.documentElement;
    if (mode === "auto") {
      el.removeAttribute("data-theme");
      localStorage.removeItem("asm-theme");
    } else {
      el.setAttribute("data-theme", mode);
      localStorage.setItem("asm-theme", mode);
    }
  }, [mode]);
  return [mode, setMode];
}
