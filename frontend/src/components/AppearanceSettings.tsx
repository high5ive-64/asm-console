import { COLORS, LAYOUTS, RailMode, setPrefs, usePrefs } from "../designs";
import { Card } from "./ui";
import { DesignPicker } from "./DesignPicker";

// A schematic of each layout, drawn with divs so it follows the chosen colour.
function Sketch({ id }: { id: string }) {
  return (
    <span className={`lay-sketch lay-${id}`} aria-hidden="true">
      <i className="ls-nav" /><i className="ls-main"><b /><b /><b /></i>
    </span>
  );
}

/** Settings → Appearance (#181): layout, colour and sidebar behaviour, and the place downloadable themes will arrive. */
export function AppearanceTab({ demo }: { demo?: boolean } = {}) {
  const p = usePrefs();
  return (
    <div className="stack">
      <Card title="Layout">
        <p className="muted small mt-0">How the app is arranged. The colour below applies to every layout.</p>
        <div className="lay-grid" role="radiogroup" aria-label="Layout">
          {LAYOUTS.filter((l) => !(demo && l.id === "original")).map((l) => (
            <button key={l.id} role="radio" aria-checked={p.layout === l.id} className={p.layout === l.id ? "lay-card on" : "lay-card"} onClick={() => setPrefs({ layout: l.id })}>
              <Sketch id={l.id} />
              <span className="lay-name">{l.label}{p.layout === l.id && <small> · in use</small>}</span>
              <span className="muted small">{l.blurb}</span>
            </button>
          ))}
        </div>
      </Card>
      <Card title="Colour">
        <p className="muted small mt-0">{COLORS.find((c) => c.id === p.color)?.blurb}. Emerald, Violet and Amber are dark only; Classic follows the light / dark / auto button in the original layout.</p>
        <DesignPicker value={p.color} onChange={(color) => setPrefs({ color })} label />
      </Card>
      <Card title="Sidebar">
        <p className="muted small mt-0">The Rail layout can slide out when you point at it, or stay expanded. The Sidebar and Chapters layouts are always expanded.</p>
        <div className="seg seg-lg" role="radiogroup" aria-label="Rail behaviour">
          {([["hover", "Slide out on hover"], ["pinned", "Always expanded"]] as [RailMode, string][]).map(([v, l]) => (
            <button key={v} role="radio" aria-checked={p.rail === v} disabled={p.layout !== "rail"} className={p.rail === v ? "on" : ""} onClick={() => setPrefs({ rail: v })}>{l}</button>
          ))}
        </div>
        {p.layout !== "rail" && <p className="muted small">Choose the Rail layout to change this.</p>}
      </Card>
      <Card title="More themes">
        <p className="muted small mt-0">Colours and layouts are listed in one place, so themes you download, or find in a marketplace, will appear here beside the built-in ones. Nothing can be installed yet.</p>
        <div className="mk-empty"><span>Marketplace</span><span className="muted small">Coming soon</span></div>
      </Card>
    </div>
  );
}
