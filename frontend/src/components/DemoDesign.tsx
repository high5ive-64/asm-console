import { useEffect, useState } from "react";
import { DesignId, applyDesign, readDesign } from "../designs";
import { DesignPicker } from "./DesignPicker";

/** The static public demo has no sidebar, so its design picker floats in the corner (#177). */
export function DemoDesign() {
  const [design, setDesign] = useState<DesignId>(readDesign);
  useEffect(() => applyDesign(design), [design]);
  return <DesignPicker value={design} onChange={setDesign} floating />;
}
