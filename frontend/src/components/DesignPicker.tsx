import { useRef } from "react";
import { DESIGNS, DesignId } from "../designs";

/** Radio group of design swatches (#177). Arrow keys move between them, as in any radio group. */
export function DesignPicker(props: { value: DesignId; onChange: (id: DesignId) => void; floating?: boolean }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  // roving tabindex: the chosen swatch is the one in the tab order, so focus has to move with the choice
  const move = (i: number, step: number) => {
    const j = (i + step + DESIGNS.length) % DESIGNS.length;
    props.onChange(DESIGNS[j].id);
    refs.current[j]?.focus();
  };
  return (
    <div className={props.floating ? "design-picker floating" : "design-picker"} role="radiogroup" aria-label="Design">
      {DESIGNS.map((d, i) => {
        const on = props.value === d.id;
        return (
          <button
            key={d.id}
            ref={(el) => { refs.current[i] = el; }}
            type="button"
            role="radio"
            aria-checked={on}
            aria-label={d.label}
            title={`${d.label} design`}
            tabIndex={on ? 0 : -1}
            className={on ? "dswatch dswatch-" + d.id + " on" : "dswatch dswatch-" + d.id}
            onClick={() => props.onChange(d.id)}
            onKeyDown={(e) => {
              if (e.key === "ArrowRight" || e.key === "ArrowDown") { e.preventDefault(); move(i, 1); }
              if (e.key === "ArrowLeft" || e.key === "ArrowUp") { e.preventDefault(); move(i, -1); }
            }}
          />
        );
      })}
    </div>
  );
}
