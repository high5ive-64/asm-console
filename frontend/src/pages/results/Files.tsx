// The Files tab (Outputs): the scan's raw tool output, with previews.
import { Fragment, useEffect, useState } from "react";
import { api, apiBlob, ApiError, FileEntry } from "../../api";
import { Empty, fmtDate } from "../../components/ui";
import { useStages } from "../../stages";
import { Glance, shade } from "../../components/Glance";
import { fileUrl } from "./shared";

const PREVIEW_TEXT = /\.(txt|log|json|ya?ml|csv|tsv|md|xml|nmap|conf)$/i;

const PREVIEW_IMG = /\.(png|jpe?g|webp)$/i;

export function FilesTab(props: { scanId: string; initial: Record<string, string | boolean> }) {
  const [path, setPath] = useState(typeof props.initial.path === "string" ? props.initial.path : "");
  const [entries, setEntries] = useState<FileEntry[] | null>(null);
  const [file, setFile] = useState<FileEntry | null>(null);
  const [text, setText] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    setEntries(null);
    api<{ entries: FileEntry[] }>(`/api/scans/${props.scanId}/files?path=${encodeURIComponent(path)}`)
      .then((r) => setEntries(r.entries))
      .catch((e) => setErr(e instanceof ApiError ? e.message : "Couldn't list"));
  }, [props.scanId, path]);
  useEffect(() => {
    setText(null);
    if (!file || !PREVIEW_TEXT.test(file.name)) return;
    if ((file.size ?? 0) > 2 * 1024 * 1024) return;
    apiBlob(`/api/scans/${props.scanId}/files/raw?path=${encodeURIComponent(file.path)}`)
      .then((r) => r.blob.text())
      .then((t) => {
        if (/\.json$/i.test(file.name)) {
          try {
            return setText(JSON.stringify(JSON.parse(t), null, 2));
          } catch {
            /* NDJSON or invalid: show as-is */
          }
        }
        setText(t);
      })
      .catch(() => setText("(couldn't load this file)"));
  }, [file, props.scanId]);
  const reg = useStages();
  // the checks that write to a top-level folder; "" for one no stage claims, such as logs
  const writesTo = (stage: string, folder: string) => Object.values(reg?.tools ?? {}).some((t) => t.stage === stage && t.folder === folder);
  const about = (e: FileEntry) => (e.dir ? (reg?.stages ?? []).filter((s) => s.folder === e.path || writesTo(s.key, e.path)).map((s) => s.title).join(" · ") : "");
  const crumbs = path ? path.split("/") : [];
  const fmtSize = (n: number | null) => (n === null ? "" : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`);
  const folders = (entries ?? []).filter((e) => e.dir && e.children).sort((a, b) => (b.children ?? 0) - (a.children ?? 0));
  const items = folders.reduce((n, e) => n + (e.children ?? 0), 0);
  return (
    <div className="stack">
    {!path && (
      <Glance name="Files by folder" onPick={(p) => { setPath(p); setFile(null); document.getElementById("file-crumbs")?.focus(); }} segs={folders.map((e, i) => ({ key: e.path, label: e.name, value: e.children ?? 0, color: shade(i) }))}>
        <b>{items}</b> item{items === 1 ? "" : "s"} in {folders.length} folder{folders.length === 1 ? "" : "s"}. Each folder holds what one part of the scan wrote.
      </Glance>
    )}
    <div className="files">
      <div className="files-list">
        <div className="crumbs" id="file-crumbs" tabIndex={-1}>
          <button className="linklike" onClick={() => setPath("")}>
            run folder
          </button>
          {crumbs.map((c, i) => (
            <Fragment key={i}>
              <span className="muted"> / </span>
              <button className="linklike" onClick={() => setPath(crumbs.slice(0, i + 1).join("/"))}>
                {c}
              </button>
            </Fragment>
          ))}
        </div>
        {err && <div className="field-error">{err}</div>}
        {!entries ? (
          <Empty>Loading…</Empty>
        ) : entries.length === 0 ? (
          <Empty>Empty folder.</Empty>
        ) : (
          <ul className="file-entries">
            {entries.map((e) => (
              <li key={e.path}>
                <button
                  className={`file-entry ${file?.path === e.path ? "on" : ""}`}
                  onClick={() => (e.dir ? (setPath(e.path), setFile(null)) : setFile(e))}
                >
                  <span aria-hidden="true">{e.dir ? "📁" : PREVIEW_IMG.test(e.name) ? "🖼" : "📄"}</span>
                  <span className="mono fe-name">{e.name}</span>
                  <span className="muted small">{e.dir ? `${e.children} item${e.children === 1 ? "" : "s"}` : fmtSize(e.size)}</span>
                  {about(e) && <span className="fe-about muted small">{about(e)}</span>}
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="files-preview">
        {!file ? (
          <Empty>Choose a file to preview it. Everything here is read-only.</Empty>
        ) : (
          <>
            <div className="inline">
              <strong className="mono">{file.name}</strong>
              <span className="muted small">
                {fmtSize(file.size)} · {fmtDate(file.modified)}
              </span>
              <span className="spacer" />
              <a className="btn btn-secondary btn-sm" href={fileUrl(props.scanId, file.path, true)}>
                Download
              </a>
            </div>
            {PREVIEW_IMG.test(file.name) ? (
              <img className="shot" src={fileUrl(props.scanId, file.path)} alt={file.name} />
            ) : PREVIEW_TEXT.test(file.name) ? (
              (file.size ?? 0) > 2 * 1024 * 1024 ? (
                <p className="muted">Too large to preview here; download it instead.</p>
              ) : (
                <pre className="preview">{text ?? "Loading…"}</pre>
              )
            ) : (
              <p className="muted">
                No preview for this type. Download it to open locally{/\.html?$/i.test(file.name) ? " (reports are downloaded rather than shown here, for safety)" : ""}.
              </p>
            )}
          </>
        )}
      </div>
    </div>
    </div>
  );
}
