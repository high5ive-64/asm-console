import { ChangeEvent, useEffect, useRef, useState } from "react";
import { api, ApiError, AiConfig, AiProvider, AiProvidersResponse, CloudlistImport, ExportToken, SecretStatus, Settings } from "../api";
import { Chip, Button, Card, ConfirmButton, Empty, Field, fmtDate, useToast } from "../components/ui";
import { DEFAULT_RISK_WEIGHTS, RISK_WEIGHT_ROWS, weightOf, withWeight } from "../riskWeights";
import { KEY_PARTS, keyValue } from "../keyValue";
import { AppearanceTab } from "../components/AppearanceSettings";
import { navigate, usePath } from "../router";

const TABS = [
  { key: "keys", label: "Sources & keys" },
  { key: "ai", label: "AI models" },
  { key: "defaults", label: "Defaults" },
  { key: "cmdb", label: "CMDB" },
  { key: "appearance", label: "Appearance" },
] as const;
type Tab = (typeof TABS)[number]["key"];

const TIER: Record<string, { label: string; tone: "good" | "info" | "warn" }> = {
  free: { label: "Free", tone: "good" },
  freemium: { label: "Free tier · paid plans", tone: "info" },
  paid: { label: "Paid", tone: "warn" },
};
const GROUPS: { key: string; title: string; intro: string }[] = [
  {
    key: "intel",
    title: "Exposure intelligence",
    intro: "Optional. Every scan works without these; each key switches on more data. Free accounts are enough except where marked Paid.",
  },
  {
    key: "cloud",
    title: "Cloud accounts (cloudlist)",
    intro:
      "Lists public IPs and DNS names straight from your cloud accounts. Either upload cloudlist's output (no keys stored here) or save read-only keys.",
  },
  { key: "discovery", title: "Discovery sources", intro: "Used by BBOT's passive discovery to find more subdomains." },
  { key: "notify", title: "Notifications", intro: "Optional. POST a summary to a webhook (Slack, Teams, or any JSON endpoint) when a scan finishes with new exposure. A first scan notifies only when it finds something; improvements stay silent. A separate events webhook gets one JSON event per new critical finding, for a SIEM or automation." },
  { key: "ticketing", title: "Ticketing (Mobilize)", intro: "Optional. Create a ticket from a host\u2019s findings and link it back, with an open/closed badge. Configure GitHub (token + owner/repo), Jira (base URL, email, API token, project) or ServiceNow (instance URL, user, password); set a preferred provider if you use more than one. Closing a linked ticket resolves the host\u2019s findings." },
];

export function SettingsPage() {
  const path = usePath();
  // /settings/appearance and /settings/ai open that tab, for links from other pages; the tabs below stay one page
  const linked = TABS.find((t) => path === `/settings/${t.key}`)?.key;
  const [tab, setTab] = useState<Tab>(linked ?? "keys");
  useEffect(() => { if (linked) setTab(linked); }, [linked]);
  const pick = (k: Tab) => {
    setTab(k);
    if (path !== "/settings") navigate("/settings");
    else if (window.location.hash) window.history.replaceState({}, "", path);   // or coming back to this tab would jump to the group again
  };
  return (
    <div className="page">
      <h1>Settings</h1>
      <div className="tabs" role="tablist">
        {TABS.map((t) => (
          <button key={t.key} role="tab" aria-selected={tab === t.key} className={tab === t.key ? "tab active" : "tab"} onClick={() => pick(t.key)}>
            {t.label}
          </button>
        ))}
      </div>
      {tab === "keys" && <KeysTab />}
      {tab === "ai" && <AiTab />}
      {tab === "defaults" && <DefaultsTab />}
      {tab === "cmdb" && <CmdbTab />}
      {tab === "appearance" && <AppearanceTab />}
    </div>
  );
}

function KeysTab() {
  const [secrets, setSecrets] = useState<SecretStatus[] | null>(null);
  const [ticketing, setTicketing] = useState<Record<string, boolean>>({});
  const load = () =>
    api<{ secrets: SecretStatus[]; ticketing: Record<string, boolean> }>("/api/secrets").then((r) => {
      setSecrets(r.secrets.filter((s) => !s.name.startsWith("ai:")));
      setTicketing(r.ticketing ?? {});
    });
  useEffect(() => {
    load();
  }, []);
  const ready = !!secrets;
  useEffect(() => {   // the browser looks for a link's #group before the groups have loaded
    const group = ready && window.location.hash ? document.getElementById(window.location.hash.slice(1)) : null;
    group?.focus({ preventScroll: true });
    group?.scrollIntoView();
  }, [ready]);
  if (!secrets) return <Empty>Loading…</Empty>;
  return (
    <div className="stack">
      <nav className="chips" aria-label="Groups on this page">
        {GROUPS.map((g) => <a key={g.key} className="chip chip-link" href={`#group-${g.key}`}>{g.title}</a>)}
      </nav>
      {GROUPS.map((g) => (
        <section key={g.key} className="stack">
          <div>
            <h2 className="h2" id={`group-${g.key}`} tabIndex={-1}>{g.title}</h2>
            <p className="muted small">{g.intro}</p>
          </div>
          {g.key === "cloud" && <CloudlistCard />}
          {g.key === "ticketing" ? (
            <div className="grid-2">
              {INTEGRATIONS.map((i) => (
                <IntegrationCard key={i.key} provider={i.key} title={i.title} fields={secrets.filter((s) => s.name.startsWith(i.key + "_"))} configured={!!ticketing[i.key]} onChange={load} />
              ))}
              {secrets.filter((s) => s.name === "ticket_provider").map((s) => (
                <ProviderCard key={s.name} s={s} configured={ticketing} onChange={load} />
              ))}
            </div>
          ) : (
            <div className="grid-2">
              {secrets
                .filter((s) => (s.group ?? "discovery") === g.key)
                .map((s) => (
                  <KeyCard key={s.name} s={s} onChange={load} />
                ))}
            </div>
          )}
        </section>
      ))}
      <Card title="SpiderFoot (self-hosted sidecar)">
        <p className="muted small">
          Free and open source. Start it with <code>docker compose --profile spiderfoot up -d</code>, then tick the SpiderFoot stage in a scan's
          options. Outsider ASM runs its <em>passive</em> modules unless you choose another use case in the scan's options. The sidecar's own web UI (http://127.0.0.1:5001) has no login and can
          run active modules, so use it for viewing only. The address is under Defaults.
        </p>
      </Card>
      <p className="muted small">
        Keys are encrypted at rest and are write-only: once saved they're never shown again, only replaced or removed. Paid options are labelled;
        nothing paid is used unless you add its key and switch it on.
      </p>
    </div>
  );
}

function CloudlistCard() {
  const [st, setSt] = useState<CloudlistImport | null>(null);
  const toast = useToast();
  const load = () => api<CloudlistImport>("/api/imports/cloudlist").then(setSt);
  useEffect(() => {
    load();
  }, []);
  const onFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (!f) return;
    try {
      const r = await api<CloudlistImport>("/api/imports/cloudlist", { method: "POST", body: await f.text() });
      setSt(r);
      toast(`Imported ${r.assets} cloud assets`, "good");
    } catch (err) {
      toast(err instanceof ApiError ? err.message : "Import failed", "bad");
    }
  };
  const clear = async () => {
    setSt(await api<CloudlistImport>("/api/imports/cloudlist", { method: "DELETE" }));
  };
  return (
    <Card
      title="Upload cloudlist output"
      actions={
        <label className="btn btn-secondary btn-sm">
          Upload file
          <input type="file" accept=".json,.jsonl,.txt" hidden onChange={onFile} />
        </label>
      }
    >
      <p className="muted small">
        Run <code>cloudlist -json -o cloud.jsonl</code> wherever your cloud credentials already live, then upload the file. A plain list of IPs
        and hostnames works too. Used by every scan until you replace or remove it.
      </p>
      {st?.present ? (
        <div className="inline">
          <Chip tone="good">imported</Chip>
          <span className="small">
            {st.assets} assets · {st.public_ips} public IPs · {st.hosts} names{st.providers?.length ? ` · ${st.providers.join(", ")}` : ""} · {fmtDate(st.updated_at ?? null)}
          </span>
          <span className="spacer" />
          <ConfirmButton small kind="ghost" onConfirm={clear} armedLabel="Click again: remove the uploaded export">
            Remove
          </ConfirmButton>
        </div>
      ) : (
        <p className="muted small">Nothing uploaded.</p>
      )}
    </Card>
  );
}

// Ticketing: one card per provider with all its fields, one Save and a connection Test (#93). Fields are matched by
// name prefix (github_token, github_repo …); the discovery "github" token has no underscore and stays a KeyCard.
const INTEGRATIONS = [
  { key: "github", title: "GitHub Issues" },
  { key: "jira", title: "Jira" },
  { key: "servicenow", title: "ServiceNow" },
] as const;
const PROVIDER_NAME: Record<string, string> = Object.fromEntries(INTEGRATIONS.map((i) => [i.key, i.title]));

function IntegrationCard(props: { provider: string; title: string; fields: SecretStatus[]; configured: boolean; onChange: () => void }) {
  const { provider, title, fields, configured } = props;
  // secrets start empty (never echoed); plain fields start at their saved value
  const initial = () => Object.fromEntries(fields.map((f) => [f.name, f.kind === "secret" ? "" : f.value ?? ""]));
  const [draft, setDraft] = useState<Record<string, string>>(initial);
  const saved = fields.map((f) => `${f.name}=${f.set}:${f.value ?? ""}:${f.updated_at}`).join("|");
  // fields a failed save didn't reach keep what was typed when the card reloads
  const unsaved = useRef<Set<string>>(new Set());
  useEffect(() => {   // reset only when what's saved changes, not on every parent render
    setDraft((d) => {
      const next = initial();
      for (const n of unsaved.current) next[n] = d[n] ?? next[n];
      unsaved.current = new Set();
      return next;
    });
    // `saved` is the fields' content; `initial` changes identity on every render, so listing it would wipe the draft.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [saved]);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const changed = fields.filter((f) => (f.kind === "secret" ? draft[f.name]?.trim() : (draft[f.name] ?? "").trim() !== (f.value ?? "")));

  const run = async (what: string, fn: () => Promise<void>) => {
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : `${what} failed`, "bad");
    } finally {
      setBusy(false);
    }
  };
  const save = () =>
    run("Save", async () => {
      const pending = new Set(changed.map((f) => f.name));
      try {
        for (const f of changed) {
          const v = draft[f.name].trim();
          // an emptied plain field is removed; an empty secret means "keep the saved one"
          await api(`/api/secrets/${f.name}`, v ? { method: "PUT", json: { value: v } } : { method: "DELETE" });
          pending.delete(f.name);
        }
        toast(`${title} settings saved`, "good");
      } finally {
        unsaved.current = pending;
        props.onChange();
      }
    });
  const test = () =>
    run("Test", async () => {
      const r = await api<{ ok: boolean; message: string }>(`/api/tickets/test/${provider}`, { method: "POST" });
      toast(`${title}: ${r.message}`, r.ok ? "good" : "bad");
    });
  const remove = () =>
    run("Remove", async () => {
      for (const f of fields.filter((f) => f.set)) await api(`/api/secrets/${f.name}`, { method: "DELETE" });
      toast(`${title} settings removed`, "info");
      props.onChange();
    });

  return (
    <Card
      title={title}
      actions={configured ? <Chip tone="good">configured</Chip> : fields.some((f) => f.set) ? <Chip tone="warn">incomplete</Chip> : <Chip>not set</Chip>}
    >
      <form className="stack" onSubmit={(e) => { e.preventDefault(); save(); }}>
        {fields.map((f) => (
          <Field
            key={f.name}
            label={f.label}
            hint={<>{f.note}{f.signup && <> <a href={f.signup} target="_blank" rel="noreferrer">Get a token</a></>}</>}
          >
            <input
              type={f.kind === "secret" ? "password" : f.kind === "url" ? "url" : "text"}
              autoComplete="off"
              aria-label={f.label}
              placeholder={f.kind === "secret" ? (f.set ? "Saved · type to replace" : "Not set") : ""}
              value={draft[f.name] ?? ""}
              onChange={(e) => setDraft({ ...draft, [f.name]: e.target.value })}
            />
          </Field>
        ))}
        <div className="inline">
          <Button kind="primary" small type="submit" disabled={busy || !changed.length}>
            Save
          </Button>
          <Button small kind="ghost" onClick={test} disabled={busy || !configured}>
            Test connection
          </Button>
          <span className="spacer" />
          {fields.some((f) => f.set) && (
            <ConfirmButton small kind="ghost" onConfirm={remove} disabled={busy} armedLabel={`Click again: remove the ${title} settings`}>
              Remove
            </ConfirmButton>
          )}
        </div>
      </form>
    </Card>
  );
}

function ProviderCard(props: { s: SecretStatus; configured: Record<string, boolean>; onChange: () => void }) {
  const { s, configured } = props;
  const toast = useToast();
  const ready = (s.choices ?? []).filter((c) => configured[c]);
  const pick = async (v: string) => {
    try {
      await api(`/api/secrets/${s.name}`, v ? { method: "PUT", json: { value: v } } : { method: "DELETE" });
      toast(v ? `Tickets will open in ${PROVIDER_NAME[v]}` : "Tickets will open in the first configured provider", "good");
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Save failed", "bad");
    }
    props.onChange();
  };
  return (
    <Card title="Preferred provider">
      <Field label="Create tickets in" hint="Only providers with every required field saved are listed. Automatic uses the first configured one.">
        <select aria-label="Preferred ticket provider" value={s.value ?? ""} onChange={(e) => pick(e.target.value)}>
          <option value="">Automatic</option>
          {ready.map((c) => (
            <option key={c} value={c}>
              {PROVIDER_NAME[c]}
            </option>
          ))}
          {s.value && !ready.includes(s.value) && <option value={s.value}>{PROVIDER_NAME[s.value] ?? s.value} (not configured)</option>}
        </select>
      </Field>
    </Card>
  );
}

function KeyCard(props: { s: SecretStatus; onChange: () => void }) {
  const { s } = props;
  const partNames = KEY_PARTS[s.name] ?? [""];
  const blank = () => partNames.map(() => "");
  const [parts, setParts] = useState<string[]>(blank);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const isUrl = s.group === "notify";   // a webhook URL carries its token, so it stays masked like a key
  const noun = isUrl ? "URL" : "key";

  const save = async () => {
    const v = keyValue(s.name, parts);
    if ("error" in v) return toast(v.error, "bad");
    setBusy(true);
    try {
      await api(`/api/secrets/${s.name}`, { method: "PUT", json: { value: v.value } });
      setParts(blank());
      toast(`${s.label} ${noun} saved`, "good");
      props.onChange();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Save failed", "bad");
    } finally {
      setBusy(false);
    }
  };
  const remove = async () => {
    await api(`/api/secrets/${s.name}`, { method: "DELETE" });
    toast(`${s.label} ${noun} removed`, "info");
    props.onChange();
  };
  const test = async () => {
    setBusy(true);
    try {
      const r = await api<{ testable: boolean; ok?: boolean; message: string }>(`/api/secrets/${s.name}/test`, { method: "POST" });
      const verdict = isUrl ? (r.ok ? "test message delivered" : "test message failed") : r.ok ? "key works" : "key rejected";
      toast(r.testable ? `${s.label}: ${verdict} (${r.message})` : r.message, r.testable && !r.ok ? "bad" : "good");
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Test failed", "bad");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card
      title={s.label}
      actions={
        <span className="inline">
          {s.tier && <Chip tone={TIER[s.tier].tone}>{TIER[s.tier].label}</Chip>}
          {s.set ? <Chip tone="good">set</Chip> : <Chip>not set</Chip>}
        </span>
      }
    >
      <p className="muted small">
        {s.note}
        {s.signup && (
          <>
            {" "}
            <a href={s.signup} target="_blank" rel="noreferrer">
              Get a key
            </a>
          </>
        )}
      </p>
      <form className={partNames.length > 1 ? "stack" : "inline"} onSubmit={(e) => { e.preventDefault(); save(); }}>
        {partNames.map((p, i) => {
          const input = (
            <input
              key={p}
              type={p.endsWith(" ID") ? "text" : "password"}
              autoComplete="off"
              aria-label={p ? `${s.label} ${p}` : `${s.label} ${noun}`}
              placeholder={p ? "" : s.set ? `Replace ${noun}…` : isUrl ? "Paste the webhook URL…" : "Paste key…"}
              value={parts[i]}
              onChange={(e) => setParts(parts.map((x, j) => (j === i ? e.target.value : x)))}
            />
          );
          return p ? <Field key={p} label={p}>{input}</Field> : input;
        })}
        {partNames.length > 1 && s.set && <span className="muted small">Saving replaces every part of the saved key.</span>}
        <span>
          <Button kind="primary" small type="submit" disabled={busy || parts.some((x) => !x.trim())}>
            Save
          </Button>
        </span>
      </form>
      {s.set && (
        <div className="inline gap-top">
          <span className="muted small">Updated {fmtDate(s.updated_at)}</span>
          <span className="spacer" />
          {s.testable && (
            <Button small kind="ghost" onClick={test} disabled={busy}>
              {isUrl ? "Send test message" : "Test"}
            </Button>
          )}
          <ConfirmButton small kind="ghost" onConfirm={remove} disabled={busy} armedLabel={`Click again: remove the ${s.label} ${noun}`}>
            Remove
          </ConfirmButton>
        </div>
      )}
    </Card>
  );
}

function DefaultsTab() {
  const [s, setS] = useState<Settings | null>(null);
  const [providers, setProviders] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const toast = useToast();

  useEffect(() => {
    api<Settings>("/api/settings").then((r) => {
      setS(r);
      setProviders(r.third_party_providers.join("\n"));
    });
  }, []);
  if (!s) return <Empty>Loading…</Empty>;

  const set = <K extends keyof Settings>(k: K, v: Settings[K]) => setS({ ...s, [k]: v });
  const num = (k: keyof Settings) => (e: ChangeEvent<HTMLInputElement>) => set(k, Number(e.target.value) as never);

  const save = async () => {
    setErrors({});
    try {
      const r = await api<Settings>("/api/settings", {
        method: "PUT",
        json: { ...s, third_party_providers: providers.split(/\s+/).filter(Boolean) },
      });
      setS(r);
      setProviders(r.third_party_providers.join("\n"));
      toast("Settings saved", "good");
    } catch (e) {
      if (e instanceof ApiError && e.issues) setErrors(Object.fromEntries(e.issues.map((i) => [i.field, i.message])));
      toast("Some values need fixing", "bad");
    }
  };

  return (
    <div className="stack">
      <Card title="Identity">
        <Field label="User-Agent" hint="Sent by every light-touch request, so your SOC can recognise the traffic." error={errors.user_agent}>
          <input value={s.user_agent} onChange={(e) => set("user_agent", e.target.value)} />
        </Field>
        <Field label="Company name" hint="Shown in report headers." error={errors.company_name}>
          <input value={s.company_name} onChange={(e) => set("company_name", e.target.value)} />
        </Field>
      </Card>
      <Card title="Scan limits">
        <div className="grid-3">
          <Field label="ZAP spider (minutes per host)" error={errors.zap_spider_minutes}>
            <input type="number" min={1} max={30} value={s.zap_spider_minutes} onChange={num("zap_spider_minutes")} />
          </Field>
          <Field label="ZAP AJAX spider (minutes per host)" error={errors.zap_ajax_minutes}>
            <input type="number" min={1} max={30} value={s.zap_ajax_minutes} onChange={num("zap_ajax_minutes")} />
          </Field>
          <Field label="TLS check concurrency" error={errors.tlsx_concurrency}>
            <input type="number" min={1} max={50} value={s.tlsx_concurrency} onChange={num("tlsx_concurrency")} />
          </Field>
          <Field label="Warn when scope exceeds (hosts)" error={errors.large_scope_warning}>
            <input type="number" min={10} value={s.large_scope_warning} onChange={num("large_scope_warning")} />
          </Field>
        </div>
        <label className="check">
          <input type="checkbox" checked={s.shodan_lookups} onChange={(e) => set("shodan_lookups", e.target.checked)} />
          Shodan host lookups with your key (free on a free account; InternetDB runs regardless)
        </label>
        <Field label="SpiderFoot sidecar address" hint="Only change this if you run SpiderFoot somewhere other than the bundled sidecar." error={errors.spiderfoot_url}>
          <input value={s.spiderfoot_url} onChange={(e) => set("spiderfoot_url", e.target.value)} />
        </Field>
      </Card>
      <Card title="Work priority SLA (days)">
        <p className="muted small">
          How long a host may wait on its owner, by the priority the Work tab gives it (P1 is the most urgent), counted from the
          first time one of its open findings was seen on it. This is the only SLA: a finding is overdue when a host it is
          still open on is. Resolving the oldest finding doesn't restart the clock, and a raised priority only brings the
          due date forward.
        </p>
        <div className="grid-4">
          {(["P1", "P2", "P3", "P4"] as const).map((pri) => (
            <Field key={pri} label={pri} error={errors.priority_sla_days}>
              <input type="number" min={1} max={3650} value={s.priority_sla_days?.[pri] ?? ""}
                onChange={(e) => set("priority_sla_days", { ...s.priority_sla_days, [pri]: Number(e.target.value) })} />
            </Field>
          ))}
        </div>
      </Card>
      <Card
        title="Risk score weights"
        actions={<Button small kind="ghost" onClick={() => set("risk_weights", DEFAULT_RISK_WEIGHTS)}>Reset to defaults</Button>}
      >
        <p className="muted small">
          A finding's 0–100 risk score adds its severity, exploitability, exposure (up to the cap) and age points, then
          multiplies by the asset's criticality. The bands stay fixed: critical from 70, high from 45, medium from 25.
          A value set to 0 drops out of the score's "why", and while any value differs from the default, scores list
          "custom weights". Higher severities, act-now and crown jewels can't count for less than the level below them.
          Save to apply; Reset fills in the documented defaults.
        </p>
        {errors.risk_weights && <div className="banner banner-warn" role="alert">{errors.risk_weights}</div>}
        {RISK_WEIGHT_ROWS.map((row) => (
          <div key={row.title}>
            <div className="small" style={{ fontWeight: 600, marginTop: 8 }}>{row.title}</div>
            <div className="grid-3">
              {row.fields.map((f) => (
                <Field key={f.key} label={f.label} error={errors[`risk_weights.${f.table}.${f.key}`]}>
                  <input type="number" min={f.min} max={f.max} step={f.step} value={weightOf(s.risk_weights, f)}
                    onChange={(e) => set("risk_weights", withWeight(s.risk_weights, f, Number(e.target.value)))} />
                </Field>
              ))}
            </div>
          </div>
        ))}
      </Card>
      <Card title="Third-party providers">
        <Field
          label="Domains treated as third parties"
          hint="Hosts that point at these are labelled third-party: observed, never tested, and never suggested as related domains. One per line."
          error={errors.third_party_providers}
        >
          <textarea rows={8} value={providers} onChange={(e) => setProviders(e.target.value)} spellCheck={false} />
        </Field>
      </Card>
      <div className="actions">
        <Button kind="primary" onClick={save}>
          Save settings
        </Button>
      </div>
      <ExportTokensCard />
    </div>
  );
}

/** Read-only tokens for scripts (#29): list scans and pull a scan's export.json, nothing else. */
function ExportTokensCard() {
  const [tokens, setTokens] = useState<ExportToken[] | null>(null);
  const [name, setName] = useState("");
  const [fresh, setFresh] = useState<{ name: string; token: string } | null>(null);
  const toast = useToast();
  const load = () => api<{ tokens: ExportToken[] }>("/api/export-tokens").then((r) => setTokens(r.tokens)).catch(() => {});
  useEffect(() => {
    load();
  }, []);
  const create = async () => {
    try {
      const r = await api<{ id: string; name: string; token: string }>("/api/export-tokens", { method: "POST", json: { name } });
      setFresh({ name: r.name, token: r.token });
      setName("");
      load();
    } catch (e) {
      toast(e instanceof ApiError ? [e.message, e.issues?.[0]?.message].filter(Boolean).join(": ") : "Couldn't create the token", "bad");
    }
  };
  const revoke = async (t: ExportToken) => {
    try {
      await api(`/api/export-tokens/${t.id}`, { method: "DELETE" });
      toast("Token revoked", "info");
      load();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't revoke the token", "bad");
    }
  };
  return (
    <Card title="Export API tokens">
      <p className="muted small">
        Read-only tokens for scripts. A token can list scans and download a scan's <span className="mono">export.json</span>, and nothing
        else: no other data, no changes, no scans. Send it as <span className="mono">Authorization: Bearer …</span>.
      </p>
      {fresh && (
        <div className="banner banner-warn" role="status">
          Copy the token for "{fresh.name}" now. It won't be shown again.
          <div className="mono small" style={{ userSelect: "all", wordBreak: "break-all", marginTop: 4 }}>{fresh.token}</div>
          <Button small kind="ghost" onClick={() => setFresh(null)}>Done</Button>
        </div>
      )}
      <div className="inline">
        <input aria-label="New token name" placeholder="Name, e.g. nightly CI pull" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} />
        <Button small kind="primary" disabled={!name.trim()} onClick={create}>Create token</Button>
      </div>
      {tokens && tokens.length > 0 && (
        <table className="table small">
          <thead>
            <tr><th>Name</th><th>Created</th><th>Last used</th><th /></tr>
          </thead>
          <tbody>
            {tokens.map((t) => (
              <tr key={t.id}>
                <td>{t.name}</td>
                <td>{fmtDate(t.created_at)}</td>
                <td>{t.last_used_at ? fmtDate(t.last_used_at) : <span className="muted">never</span>}</td>
                <td>{t.revoked_at ? <Chip tone="muted">revoked</Chip> : <ConfirmButton small kind="ghost" onConfirm={() => revoke(t)} armedLabel="Click again: scripts using it stop working">Revoke</ConfirmButton>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

type CmdbEntry = { value: string; kind: string; owner?: string | null; team?: string | null; criticality?: string | null; source?: string };
const CRIT_NAME: Record<string, string> = { crown_jewel: "crown jewel", standard: "standard", low: "low" };

function CmdbTab() {
  const [entries, setEntries] = useState<CmdbEntry[] | null>(null);
  const [text, setText] = useState("");
  const [syncing, setSyncing] = useState(false);
  const toast = useToast();
  const load = () => api<{ entries: CmdbEntry[] }>("/api/cmdb").then((r) => setEntries(r.entries));
  useEffect(() => {
    load();
  }, []);

  const importText = async (body: string) => {
    try {
      const r = await api<{ added: number; skipped: number; total: number }>("/api/cmdb/import", { method: "POST", body });
      toast(`Added ${r.added}, skipped ${r.skipped}. ${r.total} known assets.`, "good");
      setText("");
      load();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Import failed", "bad");
    }
  };
  const onFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (f) importText(await f.text());
    e.target.value = "";
  };
  const clear = async () => {
    await api("/api/cmdb", { method: "DELETE" });
    load();
  };
  const sync = async () => {
    setSyncing(true);
    try {
      const r = await api<{ records: number; matched: number; triage_updated: number }>("/api/cmdb/sync", { method: "POST" });
      toast(`Matched ${r.matched} of your hosts in ${r.records} CMDB records. Filled owner, team or criticality on ${r.triage_updated}.`, "good");
      load();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Sync failed", "bad");
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="stack">
      <Card title="Import known assets" actions={<label className="btn btn-secondary btn-sm">Upload file<input type="file" accept=".txt,.csv" hidden onChange={onFile} /></label>}>
        <p className="muted small">
          Hostnames and public IPs from your CMDB or asset register. Used to flag discovered assets that aren't recorded. Text or CSV; any
          column layout works.
        </p>
        <textarea rows={5} aria-label="Known assets to import" value={text} onChange={(e) => setText(e.target.value)} placeholder={"www.example.com\nshop.example.com\n203.0.113.10"} spellCheck={false} />
        <div className="actions">
          <Button kind="primary" small onClick={() => importText(text)} disabled={!text.trim()}>
            Import
          </Button>
        </div>
      </Card>
      <Card title="Sync from ServiceNow CMDB" actions={<Button kind="secondary" small onClick={sync} disabled={syncing}>{syncing ? "Syncing…" : "Sync now"}</Button>}>
        <p className="muted small">
          Looks up each target&rsquo;s hosts in your ServiceNow CMDB (<span className="mono">cmdb_ci</span>, by FQDN, name or IP) and reads
          the owner, support group and business criticality. These fill the latest scan&rsquo;s Triage owner, team and criticality where
          they&rsquo;re empty; anything set in Triage is kept. Criticality feeds the risk score. Read-only: nothing is written to
          ServiceNow. Uses the ServiceNow connection in Sources &amp; keys.
        </p>
      </Card>
      <Card title={`Known assets (${entries?.length ?? 0})`} actions={entries?.length ? <ConfirmButton kind="ghost" small onConfirm={clear} armedLabel="Click again: remove all known assets">Clear all</ConfirmButton> : undefined}>
        {!entries ? (
          <Empty>Loading…</Empty>
        ) : entries.length === 0 ? (
          <Empty>None yet.</Empty>
        ) : (
          <ul className="chips">
            {entries.slice(0, 300).map((e) => (
              <li key={e.value} className="chip mono" title={cmdbDetail(e)}>
                {e.value}
              </li>
            ))}
            {entries.length > 300 && <li className="muted small">…and {entries.length - 300} more</li>}
          </ul>
        )}
      </Card>
    </div>
  );
}

/** What the CMDB says about a known asset, for its tooltip: owner, team and criticality, from a sync. */
function cmdbDetail(e: CmdbEntry): string | undefined {
  const parts = [e.owner, e.team, e.criticality && CRIT_NAME[e.criticality]].filter(Boolean);
  return parts.length ? `${parts.join(" · ")}${e.source === "servicenow" ? " (ServiceNow)" : ""}` : undefined;
}

// ---- AI models (M7) — local providers only --------------------------------
const AI_KIND_LABEL: Record<string, string> = {
  ollama: "Ollama",
  lmstudio: "LM Studio",
  openai_compat: "OpenAI-compatible (local)",
};
const AI_KIND_URL: Record<string, string> = {
  ollama: "http://host.docker.internal:11434",
  lmstudio: "http://host.docker.internal:1234",
  openai_compat: "http://host.docker.internal:8000",
};
const AI_FEATURE_LABEL: Record<string, string> = {
  board_narrative: "Board narrative",
  appendix: "Technical appendix",
  triage_hints: "Triage hints",
};
const AI_FEATURES = ["board_narrative", "appendix", "triage_hints"];

function AiSimpleConfig(props: { onSaved: () => void }) {
  const [cfg, setCfg] = useState<AiConfig | null>(null);
  const [baseUrl, setBaseUrl] = useState("");
  const [model, setModel] = useState("");
  const [key, setKey] = useState("");          // blank = keep existing
  const [autorun, setAutorun] = useState(false);
  const [busy, setBusy] = useState<"" | "save" | "test">("");
  const [models, setModels] = useState<string[]>([]);
  const [modelsBusy, setModelsBusy] = useState(false);
  const [custom, setCustom] = useState(false);
  const loadModels = async (url: string, pid: string | null) => {
    if (!url.trim()) { setModels([]); return; }
    setModelsBusy(true);
    try {
      const r = await api<{ models: string[] }>("/api/ai/models", { method: "POST", json: { base_url: url.trim(), provider_id: pid } });
      setModels(r.models || []);
    } catch { setModels([]); } finally { setModelsBusy(false); }
  };
  const toast = useToast();
  useEffect(() => {
    api<AiConfig>("/api/ai/config")
      .then((c) => { setCfg(c); setBaseUrl(c.base_url || "http://host.docker.internal:1234"); setModel(c.model || ""); setAutorun(c.autorun); void loadModels(c.base_url || "http://host.docker.internal:1234", c.provider_id); })
      .catch(() => setCfg({ configured: false, base_url: "", has_key: false, model: "", provider_id: null, autorun: false, advanced: false }));
  }, []);
  const persist = async (): Promise<string | null> => {
    const body: Record<string, unknown> = { base_url: baseUrl.trim(), model: model.trim(), autorun };
    if (key.trim()) body.key = key.trim();
    const r = await api<{ saved: boolean; provider_id: string }>("/api/ai/config", { method: "PUT", json: body });
    setKey("");
    props.onSaved();
    return r.provider_id;
  };
  const onSave = async () => {
    setBusy("save");
    try { await persist(); toast(cfg?.configured ? "Saved" : "AI is ready — open a scan's AI tab to generate a summary.", "good"); }
    catch (e) { toast(e instanceof ApiError ? e.message : "Save failed", "bad"); }
    finally { setBusy(""); }
  };
  const onTest = async () => {
    setBusy("test");
    try {
      const pid = await persist();
      if (!pid) throw new Error("not saved");
      const r = await api<{ ok: boolean; sample?: string; message?: string }>(`/api/ai/providers/${pid}/test`, { method: "POST", json: { model: model.trim() } });
      toast(r.ok ? `Works — model replied: ${r.sample}` : `Failed: ${r.message}`, r.ok ? "good" : "bad");
    } catch (e) { toast(e instanceof ApiError ? e.message : "Test failed", "bad"); }
    finally { setBusy(""); }
  };
  if (!cfg) return <Empty>Loading…</Empty>;
  const disabled = busy !== "" || !baseUrl.trim() || !model.trim();
  return (
    <Card title="AI model">
      <div className="stack">
        <Field label="Base URL" hint="Your local model server. From the container, your own machine is host.docker.internal.">
          <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="http://host.docker.internal:1234" />
        </Field>
        <Field label="Model" hint={models.length ? `${models.length} model(s) loaded on the server — pick the one you want.` : "Click Refresh models, or type the id your server has loaded."}>
          {models.length > 0 && !custom ? (
            <select
              value={models.includes(model) ? model : ""}
              onChange={(e) => { if (e.target.value === "__custom__") setCustom(true); else setModel(e.target.value); }}
            >
              <option value="" disabled>— choose a model —</option>
              {models.map((m) => <option key={m} value={m}>{m}</option>)}
              <option value="__custom__">Custom id…</option>
            </select>
          ) : (
            <input value={model} onChange={(e) => setModel(e.target.value)} placeholder="e.g. qwen2.5-instruct" />
          )}
          <div className="inline" style={{ marginTop: 6, gap: 8 }}>
            <Button small kind="ghost" onClick={() => loadModels(baseUrl, cfg.provider_id)} disabled={modelsBusy}>
              {modelsBusy ? "Loading models…" : "Refresh models"}
            </Button>
            {models.length > 0 && (
              <Button small kind="ghost" onClick={() => setCustom((v) => !v)}>
                {custom ? "Pick from list" : "Type a custom id"}
              </Button>
            )}
          </div>
        </Field>
        <Field label="API key (optional)" hint={cfg.has_key ? "A key is saved. Leave blank to keep it, or type a new one to replace it." : "Only if your local server needs a bearer token. Stored encrypted, never placed in a prompt."}>
          <input type="password" value={key} onChange={(e) => setKey(e.target.value)} placeholder={cfg.has_key ? "•••••• (saved)" : ""} />
        </Field>
        <label className="ai-check">
          <input type="checkbox" checked={autorun} onChange={(e) => setAutorun(e.target.checked)} />
          <span>Automatically generate AI summaries after each scan</span>
        </label>
        <div className="inline" style={{ gap: 8 }}>
          <Button kind="primary" small onClick={onSave} disabled={disabled}>{busy === "save" ? "Saving…" : "Save"}</Button>
          <Button kind="ghost" small onClick={onTest} disabled={disabled}>{busy === "test" ? "Testing…" : "Test"}</Button>
        </div>
      </div>
    </Card>
  );
}

function AiTab() {
  const [data, setData] = useState<AiProvidersResponse | null>(null);
  const load = () => api<AiProvidersResponse>("/api/ai/providers").then(setData);
  useEffect(() => {
    load().catch(() => setData({ providers: [], kinds: ["ollama", "lmstudio", "openai_compat"], features: {} }));
  }, []);
  if (!data) return <Empty>Loading…</Empty>;
  return (
    <div className="stack">
      <Card title="Local AI models">
        <p className="muted small">
          Draft an executive summary, a technical appendix and triage hints from a scan's own data. This build supports
          <strong> local providers only</strong> — Ollama, LM Studio, or any OpenAI-compatible local server — so your scan
          data never leaves your machine. The model only reads the data and writes text; it is never given tools or actions,
          and a human approves anything before it enters a report.
        </p>
      </Card>
      <AiSimpleConfig onSaved={load} />
      <details className="ai-advanced">
        <summary>Advanced — multiple providers &amp; per-feature models</summary>
        <div className="stack" style={{ marginTop: 12 }}>
          <AiAddProvider kinds={data.kinds.length ? data.kinds : ["ollama", "lmstudio", "openai_compat"]} onAdded={load} />
          {data.providers.length > 0 && (
            <Card title="Providers">
              <div className="stack">
                {data.providers.map((pr) => (
                  <AiProviderRow key={pr.id} p={pr} onChange={load} />
                ))}
              </div>
            </Card>
          )}
          <Card title="Which model does what">
            {data.providers.length === 0 ? (
              <Empty>Add a provider above, then assign a model to each feature.</Empty>
            ) : (
              <div className="stack">
                {AI_FEATURES.map((f) => (
                  <AiFeatureRow key={f} feature={f} cfg={data.features[f]} providers={data.providers} onSaved={load} />
                ))}
              </div>
            )}
          </Card>
        </div>
      </details>
    </div>
  );
}

function AiAddProvider(props: { kinds: string[]; onAdded: () => void }) {
  const [kind, setKind] = useState("ollama");
  const [label, setLabel] = useState("");
  const [baseUrl, setBaseUrl] = useState(AI_KIND_URL["ollama"]);
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const changeKind = (k: string) => {
    setKind(k);
    setBaseUrl(AI_KIND_URL[k] ?? "");
  };
  const add = async () => {
    setBusy(true);
    try {
      await api("/api/ai/providers", { method: "POST", json: { kind, label: label || AI_KIND_LABEL[kind], base_url: baseUrl, key: key || undefined } });
      toast("Provider added", "good");
      setLabel("");
      setKey("");
      props.onAdded();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Add failed", "bad");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Add a local provider">
      <div className="stack">
        <Field label="Type">
          <select value={kind} onChange={(e) => changeKind(e.target.value)}>
            {props.kinds.map((k) => (
              <option key={k} value={k}>{AI_KIND_LABEL[k] ?? k}</option>
            ))}
          </select>
        </Field>
        <Field label="Name"><input value={label} onChange={(e) => setLabel(e.target.value)} placeholder={AI_KIND_LABEL[kind]} /></Field>
        <Field label="Base URL" hint="Must be a loopback / private host. From the container, your own machine is host.docker.internal.">
          <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
        </Field>
        <Field label="API key (optional)" hint="Only if your local server needs a bearer token. Stored encrypted and never placed in a prompt.">
          <input type="password" value={key} onChange={(e) => setKey(e.target.value)} />
        </Field>
        <div><Button kind="primary" small onClick={add} disabled={busy || !baseUrl.trim()}>Add provider</Button></div>
      </div>
    </Card>
  );
}

function AiProviderRow(props: { p: AiProvider; onChange: () => void }) {
  const { p } = props;
  const [model, setModel] = useState("");
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const test = async () => {
    if (!model.trim()) {
      toast("Enter a model name to test", "info");
      return;
    }
    setBusy(true);
    try {
      const r = await api<{ ok: boolean; message?: string; sample?: string }>(`/api/ai/providers/${p.id}/test`, { method: "POST", json: { model } });
      toast(r.ok ? `Works — model replied: ${r.sample}` : `Failed: ${r.message}`, r.ok ? "good" : "bad");
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Test failed", "bad");
    } finally {
      setBusy(false);
    }
  };
  const remove = async () => {
    await api(`/api/ai/providers/${p.id}`, { method: "DELETE" });
    toast("Provider removed", "info");
    props.onChange();
  };
  return (
    <div className="ai-provider stack">
      <div className="toolbar" style={{ justifyContent: "space-between" }}>
        <span className="inline">
          <strong>{p.label}</strong> <Chip tone="muted">{AI_KIND_LABEL[p.kind] ?? p.kind}</Chip>
          {p.secret_name && <Chip tone="info">key</Chip>}
        </span>
        <ConfirmButton small kind="ghost" onConfirm={remove} disabled={busy} armedLabel="Click again: remove this provider">Remove</ConfirmButton>
      </div>
      <div className="muted small mono">{p.base_url}</div>
      <div className="ai-row">
        <input value={model} onChange={(e) => setModel(e.target.value)} placeholder="model name (e.g. llama3.1)" />
        <Button small kind="ghost" onClick={test} disabled={busy}>Test</Button>
      </div>
    </div>
  );
}

function AiFeatureRow(props: { feature: string; cfg?: { provider_id: string | null; model: string | null }; providers: AiProvider[]; onSaved: () => void }) {
  const [pid, setPid] = useState(props.cfg?.provider_id ?? "");
  const [model, setModel] = useState(props.cfg?.model ?? "");
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const save = async () => {
    setBusy(true);
    try {
      await api("/api/ai/features", { method: "PUT", json: { feature: props.feature, provider_id: pid || null, model: model || null } });
      toast(`${AI_FEATURE_LABEL[props.feature]} saved`, "good");
      props.onSaved();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Save failed", "bad");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="ai-row ai-feature">
      <Field label={AI_FEATURE_LABEL[props.feature]}>
        <select value={pid} onChange={(e) => setPid(e.target.value)}>
          <option value="">— none —</option>
          {props.providers.map((p) => (
            <option key={p.id} value={p.id}>{p.label}</option>
          ))}
        </select>
      </Field>
      <Field label="Model"><input value={model} onChange={(e) => setModel(e.target.value)} placeholder="e.g. llama3.1" /></Field>
      <Button small kind="primary" onClick={save} disabled={busy}>Save</Button>
    </div>
  );
}
