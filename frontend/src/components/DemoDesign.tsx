import { setPrefs, usePrefs } from "../designs";
import { DesignPicker } from "./DesignPicker";

/** The static public demo has no sidebar, so its colour picker floats in the corner (#177, #181). */
export function DemoDesign() {
  const { color } = usePrefs();
  return <DesignPicker value={color} onChange={(color) => setPrefs({ color })} floating />;
}
