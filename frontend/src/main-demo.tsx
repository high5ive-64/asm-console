import { createRoot } from "react-dom/client";
import { ToastProvider } from "./components/ui";
import { DemoDesign } from "./components/DemoDesign";
import { DemoView } from "./pages/Demo";
import snapshot from "./demo_snapshot.json";
import { initTheme } from "./designs";

initTheme();   // before the first paint, so a saved look never flashes the default
createRoot(document.getElementById("root")!).render(
  <ToastProvider>
    <DemoDesign />
    <DemoView snap={snapshot as unknown as { scanId: string; meta: Record<string, unknown>; endpoints: Record<string, unknown> }} standalone />
  </ToastProvider>
);
