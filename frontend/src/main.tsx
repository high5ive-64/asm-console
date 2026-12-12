import { createRoot } from "react-dom/client";
import { App } from "./App";
import { ToastProvider } from "./components/ui";
import { applyDesign, readDesign } from "./designs";

applyDesign(readDesign());   // before the first paint, so a saved design never flashes Classic
createRoot(document.getElementById("root")!).render(
  <ToastProvider>
    <App />
  </ToastProvider>
);
