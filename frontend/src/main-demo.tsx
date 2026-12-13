import { createRoot } from "react-dom/client";
import { ToastProvider } from "./components/ui";
import { DemoSite } from "./pages/DemoSite";
import { enableHashRoutes } from "./router";
import { getPrefs, initTheme, setPrefs } from "./designs";

enableHashRoutes();   // GitHub Pages can't serve deep links, so the demo's routes live in the hash (#185)
initTheme();   // before the first paint, so a saved look never flashes the default
if (getPrefs().layout === "original") setPrefs({ layout: "rail" });   // Original needs the live app's shell
createRoot(document.getElementById("root")!).render(
  <ToastProvider>
    <DemoSite />
  </ToastProvider>
);
