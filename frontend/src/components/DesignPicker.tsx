import { useRef } from "react";
import { COLORS, ColorId } from "../designs";

/** Radio group of colour swatches (#177, #181). Arrow keys move between them, as in any radio group. `value` is null while an
 *  installed theme is in use (#182): none of the built-in colours is then the chosen one. */
export function DesignPicker(props: { value: ColorId | null; onChange: (id: ColorId) => void; floating?: boolean; label?: boolean }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  // roving tabindex: the chosen swatch is the one in the tab order, so focus has to move with the choice
  const move = (i: number, step: number) => {
    const j = (i + step + COLORS.length) % COLORS.length;
    props.onChange(COLORS[j].id);
    refs.current[j]?.focus();
  };
  return (
    <div className={props.floating ? "design-picker floating" : props.label ? "design-picker labelled" : "design-picker"} role="radiogroup" aria-label="Colour">
      {COLORS.map((d, i) => {
        const on = props.value === d.id;
        return (
          <button
            key={d.id}
            ref={(el) => { refs.current[i] = el; }}
            type="button"
            role="radio"
            aria-checked={on}
            aria-label={d.label}
            title={`${d.label}`}
            tabIndex={on || (props.value === null && i === 0) ? 0 : -1}
            className={props.label ? (on ? "dpill on" : "dpill") : on ? "dswatch dswatch-" + d.id + " on" : "dswatch dswatch-" + d.id}
            onClick={() => props.onChange(d.id)}
            onKeyDown={(e) => {
              if (e.key === "ArrowRight" || e.key === "ArrowDown") { e.preventDefault(); move(i, 1); }
              if (e.key === "ArrowLeft" || e.key === "ArrowUp") { e.preventDefault(); move(i, -1); }
            }}
          >
            {props.label && <><i className={"dswatch dswatch-" + d.id} aria-hidden="true" /><span className="dswatch-name">{d.label}</span></>}
          </button>
        );
      })}
    </div>
  );
}
