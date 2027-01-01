import { useState } from "react";
import { COLORS, LAYOUTS, RailMode, installTheme, removeTheme, selectTheme, setPrefs, useInstalled, usePrefs } from "../designs";
import { api } from "../api";
import { MAX_THEME_BYTES, Theme, compareVersions, validateTheme } from "../themeFormat";
import { Card, Button } from "./ui";
import { DesignPicker } from "./DesignPicker";

// A schematic of each layout, drawn with divs so it follows the chosen colour.
function Sketch({ id }: { id: string }) {
  return (
    <span className={`lay-sketch lay-${id}`} aria-hidden="true">
      <i className="ls-nav" /><i className="ls-main"><b /><b /><b /></i>
    </span>
  );
}

/** Turns the findings list's single-letter keys off, for people who use speech input (WCAG 2.1.4). Also in the list of keys. */
export function KeysSetting() {
  const on = usePrefs().keys !== false;
  return (
    <label className="check">
      <input type="checkbox" checked={on} onChange={(e) => setPrefs({ keys: e.target.checked ? undefined : false })} />
      Single-letter keys in Findings
    </label>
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
        <p className="muted small mt-0">{p.theme ? "An installed theme is in use; choose a colour to leave it" : COLORS.find((c) => c.id === p.color)?.blurb}. Every colour has a light and a dark version: the light / dark button (Theme menu, or the sidebar footer in Original) switches it, and Classic also has Auto.</p>
        <DesignPicker value={p.theme ? null : p.color} onChange={(color) => setPrefs({ color })} label />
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
      <Card title="Work screens">
        <label className="check">
          <input type="checkbox" checked={p.work !== false} onChange={(e) => setPrefs({ work: e.target.checked ? undefined : false })} aria-describedby="work-about" />
          Use the new Work screens
        </label>
        <p id="work-about" className="muted small">Findings opens on what needs you first, with today's list under Everything, and each host's decision has its own window. Untick to go back to the earlier screens; saved in this browser.</p>
        {p.work !== false && <><KeysSetting /><p className="muted small">Press ? in Findings to list them. Turn them off if you use speech input.</p></>}
      </Card>
      <Themes demo={demo} />
    </div>
  );
}

const STRIP = ["--bg", "--panel", "--accent", "--text"] as const;
/** Four of a theme's own colours, as a strip. The values passed the validator, so they are plain colours. */
function Strip({ theme }: { theme: Theme }) {
  return <span className="thm-strip" aria-hidden="true">{STRIP.map((k) => <i key={k} style={{ background: theme.tokens[k] }} />)}</span>;
}

/** Install, use, update and remove themes (#182). A theme is a small JSON file: colours and a layout, never code. Whatever
 *  the source (a file, pasted text or an https address the server fetches), it is validated here and shown for review
 *  before it is installed. */
function Themes({ demo }: { demo?: boolean }) {
  const p = usePrefs();
  const list = useInstalled();
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [from, setFrom] = useState<string | undefined>();
  const [review, setReview] = useState<Theme | null>(null);
  const [errors, setErrors] = useState<string[]>([]);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  const consider = (data: unknown, source?: string) => {
    const v = validateTheme(data);
    if (!v.ok) { setErrors(v.errors); setReview(null); return; }
    setErrors([]); setReview(v.theme); setFrom(source); setNote("");
  };
  const fromText = (raw: string) => {
    if (raw.length > MAX_THEME_BYTES) { setErrors([`that is larger than ${MAX_THEME_BYTES / 1024} KB, so it isn't a theme`]); setReview(null); return; }
    try { consider(JSON.parse(raw)); } catch { setErrors(["that isn't valid JSON"]); setReview(null); }
  };
  const fromUrl = async () => {
    setBusy(true); setNote("");
    try { consider((await api<{ theme: unknown }>("/api/themes/fetch", { method: "POST", json: { url } })).theme, url.trim()); }
    catch (e) { setErrors([e instanceof Error ? e.message : "couldn't fetch that address"]); setReview(null); }
    finally { setBusy(false); }
  };
  const fromFile = async (f: File | undefined) => {
    if (!f) return;
    if (f.size > MAX_THEME_BYTES) { setErrors([`that file is larger than ${MAX_THEME_BYTES / 1024} KB, so it isn't a theme`]); setReview(null); return; }
    fromText(await f.text());
  };
  const confirm = () => {
    if (!review) return;
    const r = installTheme(review, from);
    if (!r.ok) { setErrors([r.error]); return; }
    setNote(r.updated ? `${review.label} updated to ${review.version}` : `${review.label} ${review.version} installed`);
    setReview(null); setText(""); setUrl(""); setErrors([]);
  };
  const check = async (t: Theme, source: string) => {
    setBusy(true); setNote(""); setErrors([]);
    try {
      const v = validateTheme((await api<{ theme: unknown }>("/api/themes/fetch", { method: "POST", json: { url: source } })).theme);
      if (!v.ok) setErrors(v.errors);
      else if (v.theme.id !== t.id) setErrors([`the file at that address is a different theme (${v.theme.id}), so ${t.label} was not changed`]);
      else if (compareVersions(v.theme.version, t.version) <= 0) setNote(`${t.label} ${t.version} is up to date`);
      else { const r = installTheme(v.theme, source); setNote(r.ok ? `${t.label} updated to ${v.theme.version}` : r.error); }
    } catch (e) { setErrors([e instanceof Error ? e.message : "couldn't check for an update"]); }
    finally { setBusy(false); }
  };

  return (
    <>
      <Card title="Install a theme">
        <p className="muted small mt-0">A theme is a small JSON file of colours and a layout. It can't run code and can only set the colours listed in the format; anything else is refused. You see it before it is installed.</p>
        <div className="thm-form">
          <label className="muted small" htmlFor="thm-text">Paste a theme</label>
          <textarea id="thm-text" className="thm-text" rows={4} spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} placeholder='{ "format": 1, "id": "my-theme", … }' />
          <div className="thm-actions">
            <Button onClick={() => fromText(text)} disabled={!text.trim()}>Review pasted theme</Button>
            <label className="btn btn-ghost thm-file">Choose a file<input type="file" accept=".json,application/json" onChange={(e) => { void fromFile(e.target.files?.[0]); e.target.value = ""; }} /></label>
          </div>
          {!demo && (
            <>
              <label className="muted small" htmlFor="thm-url">Or an https address</label>
              <div className="thm-actions">
                <input id="thm-url" type="url" inputMode="url" placeholder="https://example.com/theme.json" value={url} onChange={(e) => setUrl(e.target.value)} />
                <Button onClick={() => void fromUrl()} disabled={!url.trim() || busy}>{busy ? "Fetching…" : "Fetch"}</Button>
              </div>
              <p className="muted small mt-0">This server fetches it (https only, public addresses, no redirects, 64 KB at most), because the page itself can't reach other sites.</p>
            </>
          )}
        </div>
        {errors.length > 0 && (
          <div className="thm-errors" role="alert"><strong>That can't be installed:</strong><ul>{errors.map((e) => <li key={e}>{e}</li>)}</ul></div>
        )}
        {review && (
          <div className="thm-review" role="group" aria-label="Review before installing">
            <Strip theme={review} />
            <span className="thm-info"><span><strong>{review.label}</strong> <small>{review.version}</small></span>
              <span className="muted small">{review.blurb ?? "No description"} · {review.scheme} · based on {review.base}{review.layout ? `, opens the ${review.layout} layout` : ""}{review.author ? ` · by ${review.author}` : ""}{from ? ` · from ${new URL(from).host}` : ""}</span>
            </span>
            <Button kind="primary" onClick={confirm}>Install</Button>
            <Button onClick={() => setReview(null)}>Cancel</Button>
          </div>
        )}
        {note && <p className="muted small" role="status">{note}</p>}
      </Card>
      <Card title="Installed themes">
        {list.length === 0 ? (
          <div className="mk-empty"><span>None installed</span><span className="muted small">Marketplace · coming soon</span></div>
        ) : (
          <ul className="thm-list">
            {list.map(({ theme: t, source }) => (
              <li key={t.id} className="thm-row">
                <Strip theme={t} />
                <span className="thm-info"><span><strong>{t.label}</strong> <small>{t.version}</small></span>
                  <span className="muted small">{t.blurb ?? t.id} · {t.scheme}{t.author ? ` · by ${t.author}` : ""}{source ? ` · ${new URL(source).host}` : ""}</span>
                </span>
                {p.theme === t.id ? <span className="thm-use">In use</span> : <button type="button" className="btn btn-secondary" aria-label={`Use ${t.label}`} onClick={() => selectTheme(t.id)}>Use</button>}
                {source && !demo && <button type="button" className="btn btn-secondary" aria-label={`Check ${t.label} for an update`} disabled={busy} onClick={() => void check(t, source)}>Check for update</button>}
                <button type="button" className="btn btn-secondary" aria-label={`Remove ${t.label}`} onClick={() => removeTheme(t.id)}>Remove</button>
              </li>
            ))}
          </ul>
        )}
        {p.theme && <p className="muted small">Removing the theme in use returns to Amber.</p>}
      </Card>
    </>
  );
}
