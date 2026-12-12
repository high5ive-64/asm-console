import { createRoot } from "react-dom/client";
import { ToastProvider } from "./components/ui";
import { DemoDesign } from "./components/DemoDesign";
import { DemoView } from "./pages/Demo";
import snapshot from "./demo_snapshot.json";
import { applyDesign, readDesign } from "./designs";

applyDesign(readDesign());   // before the first paint, so a saved design never flashes Classic
createRoot(document.getElementById("root")!).render(
  <ToastProvider>
    <DemoDesign />
    <DemoView snap={snapshot as unknown as { scanId: string; meta: Record<string, unknown>; endpoints: Record<string, unknown> }} standalone />
  </ToastProvider>
);
