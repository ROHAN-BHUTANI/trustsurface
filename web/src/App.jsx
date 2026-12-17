import React, { useEffect, useMemo, useRef, useState } from "react";
import cytoscape from "cytoscape";
import { get, post, STATIC } from "./api.js";

const TABS = ["Overview", "Fix-first plan", "Assets", "APIs", "Infrastructure", "Vulnerabilities", "Third parties", "Shadow", "Changes", "Graph", "Evaluation"];

const Badge = ({ v, children }) => <span className={`badge b-${v}`}>{children ?? v}</span>;
const num = (x, d = 1) => (x === null || x === undefined ? "-" : Number(x).toFixed(d));

function Table({ cols, rows, onRow, empty = "Nothing to show." }) {
  if (!rows?.length) return <div className="muted">{empty}</div>;
  return (
    <table>
      <thead><tr>{cols.map((c) => <th key={c.h}>{c.h}</th>)}</tr></thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i} className={onRow ? "click" : ""} onClick={() => onRow && onRow(r)}>
            {cols.map((c) => <td key={c.h}>{c.f(r)}</td>)}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function EvidenceLinks({ ids, open }) {
  return <>{(ids || []).map((id) => <span key={id} className="ev" onClick={(e) => { e.stopPropagation(); open(id); }}>#{id}</span>)}</>;
}

function Drawer({ title, onClose, children }) {
  return (
    <div className="drawer">
      <button className="btn x" onClick={onClose}>Close</button>
      <h2>{title}</h2>
      {children}
    </div>
  );
}

function EvidenceDrawer({ id, onClose }) {
  const [e, setE] = useState(null);
  useEffect(() => { get(`/evidence/${id}`).then(setE).catch((x) => setE({ error: String(x) })); }, [id]);
  return (
    <Drawer title={`Evidence #${id}`} onClose={onClose}>
      {!e ? "Loading..." : e.error ? <div className="err">{e.error}</div> : (
        <>
          <div className="kv"><div>Source</div><div>{e.source}</div><div>Kind</div><div>{e.kind}</div><div>Subject</div><div>{e.subject}</div><div>Observed</div><div>{e.observed_at}</div><div>Ledger hash</div><div style={{ wordBreak: "break-all" }}>{e.hash ? e.hash.slice(0, 24) + "..." : "-"}</div><div>Previous</div><div style={{ wordBreak: "break-all" }}>{e.prev_hash ? e.prev_hash.slice(0, 24) + "..." : "(genesis)"}</div></div>
          <pre>{JSON.stringify(e.raw, null, 2)}</pre>
        </>
      )}
    </Drawer>
  );
}

function FindingDrawer({ f, onClose, openEv }) {
  return (
    <Drawer title={`${f.cve} on ${f.asset}`} onClose={onClose}>
      <div className="kv">
        <div>Status</div><div><Badge v={f.status} /> confidence {num(f.confidence, 2)}</div>
        <div>Risk</div><div><Badge v={f.band} /> {f.risk_explanation}</div>
        <div>Component</div><div>{f.product} {f.version || ""}</div>
        <div>CVSS / EPSS</div><div>{f.cvss ?? "-"} / {f.epss !== null ? num(f.epss, 3) : "-"} {f.kev && <Badge v="kev">CISA KEV</Badge>}</div>
        <div>Evidence</div><div><EvidenceLinks ids={f.evidence_ids} open={openEv} /></div>
      </div>
      <p>{f.title}</p>
      <h2>Why the platform says this</h2>
      {(f.reasoning || []).map((r, i) => <div key={i} className="reason">{r}</div>)}
      {f.judge?.verdict && (
        <>
          <h2>Evidence-bound AI judge</h2>
          <div className="kv"><div>Verdict</div><div>{f.judge.verdict} ({num(f.judge.confidence, 2)})</div><div>Model</div><div>{f.judge.model} via {f.judge.provider}</div>
            <div>Cited evidence</div><div>{(f.judge.cited || []).map((n) => `E${n}`).join(", ") || "none"}</div></div>
          {(f.judge.prerequisites || []).length > 0 && <><div className="muted">Unverified prerequisites</div><ul>{f.judge.prerequisites.map((p, i) => <li key={i}>{p}</li>)}</ul></>}
        </>
      )}
    </Drawer>
  );
}

function Overview({ data, openAsset, openEv }) {
  if (!data) return null;
  const q = data.questions;
  const total = Math.max(1, Object.values(q.vulnerable.bands).reduce((a, b) => a + b, 0));
  const colors = { critical: "var(--critical)", high: "var(--high)", medium: "var(--medium)", low: "var(--low)" };
  return (
    <>
      <div className="cards">
        <div className="card"><h3>What does the organisation expose?</h3><div className="big">{q.exposes.headline}</div><div className="muted">{q.exposes.nonprod_exposed} non-production environments reachable</div></div>
        <div className="card"><h3>What does it depend on?</h3><div className="big">{q.depends_on.headline}</div><div className="muted">{q.depends_on.top.map((t) => `${t.name} (${t.risk})`).join(", ")}</div></div>
        <div className="card"><h3>What is vulnerable?</h3><div className="big">{q.vulnerable.headline}</div></div>
        <div className="card"><h3>What has changed?</h3><div className="big">{q.changed.headline}</div><div className="muted">{Object.entries(q.changed.by_kind).map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`).join(" | ")}</div></div>
        <div className="card"><h3>Where is the greatest risk?</h3><div className="big">{q.greatest_risk.headline}</div></div>
      </div>
      <div className="panel">
        <h2>Reported findings by risk band</h2>
        <div className="bar">{Object.entries(q.vulnerable.bands).map(([b, n]) => <div key={b} style={{ width: `${(100 * n) / total}%`, background: colors[b] }} title={`${b}: ${n}`} />)}</div>
        <div className="legend muted">{Object.entries(q.vulnerable.bands).map(([b, n]) => <span key={b}><i style={{ background: colors[b] }} />{b} {n}</span>)}</div>
      </div>
      <div className="grid2">
        <div className="panel"><h2>Highest-risk assets</h2>
          <Table rows={q.greatest_risk.assets} onRow={(r) => openAsset(r.name)} cols={[
            { h: "Asset", f: (r) => r.name }, { h: "Risk", f: (r) => <Badge v={r.band}>{r.risk}</Badge> }, { h: "Why", f: (r) => <span className="muted">{r.why}</span> }]} /></div>
        <div className="panel"><h2>Highest-risk findings</h2>
          <Table rows={q.greatest_risk.findings} cols={[
            { h: "Finding", f: (r) => `${r.cve}` }, { h: "Asset", f: (r) => r.asset }, { h: "Risk", f: (r) => <Badge v={r.band}>{r.risk}</Badge> }]} /></div>
      </div>
      <div className="muted">Scan #{data.scan.id} ({data.scan.mode}), judge: {data.scan.summary.judge}. Feeds fetched {data.feeds.fetched_at?.slice(0, 10)}, CISA KEV catalog {data.feeds.kev_version}. Every finding opens its evidence ledger entries.</div>
    </>
  );
}

function Assets({ rows, openAsset }) {
  const [mode, setMode] = useState("owned");
  const shown = (rows || []).filter((a) => mode === "all" || (mode === "owned" ? a.owned : a.shadow));
  return (
    <div className="panel">
      <div className="chips" style={{ marginBottom: 10 }}>
        {["owned", "shadow", "all"].map((m) => <button key={m} className={`btn ${mode === m ? "on" : ""}`} onClick={() => setMode(m)}>{m === "owned" ? "Attributed to the organisation" : m === "shadow" ? "Shadow only" : "All candidates (incl. rejected)"}</button>)}
      </div>
      <Table rows={shown} onRow={(r) => openAsset(r.name)} cols={[
        { h: "Asset", f: (r) => <>{r.name} {r.shadow && <Badge v="shadow">shadow</Badge>} {r.historical && <Badge v="info">historical</Badge>}</> },
        { h: "Owner prob.", f: (r) => num(r.attribution, 2) },
        { h: "Environment", f: (r) => r.owned && r.kind === "host" ? `${r.env} (${num(r.env_confidence, 2)})` : "-" },
        { h: "IP", f: (r) => r.ip || (r.infra?.cname || []).join(", ") || "-" },
        { h: "Services", f: (r) => (r.services || []).join(", ") || "-" },
        { h: "Risk", f: (r) => r.owned && r.kind === "host" ? <Badge v={r.band}>{r.risk}</Badge> : "-" },
      ]} />
    </div>
  );
}

function AssetDrawer({ name, onClose, openEv, openFinding }) {
  const [d, setD] = useState(null);
  useEffect(() => { get(`/assets/${encodeURIComponent(name)}`).then(setD); }, [name]);
  if (!d) return <Drawer title={name} onClose={onClose}>Loading...</Drawer>;
  const a = d.asset;
  return (
    <Drawer title={name} onClose={onClose}>
      <div className="kv">
        <div>Risk</div><div><Badge v={a.band}>{a.risk}</Badge> {a.risk_explanation}</div>
        <div>Attribution</div><div>{num(a.attribution, 3)} {a.owned ? "(attributed)" : "(rejected)"}</div>
        <div>Environment</div><div>{a.env} ({num(a.env_confidence, 2)})</div>
        <div>Business services</div><div>{(a.services || []).join(", ") || "none mapped"}</div>
        <div>Evidence</div><div><EvidenceLinks ids={a.evidence_ids} open={openEv} /></div>
      </div>
      <h2>Attribution reasoning</h2>
      {(a.attribution_reasons || []).map((r, i) => <div key={i} className="reason">{r.weight > 0 ? "+" : ""}{r.weight} {r.text} {r.evidence_id && <EvidenceLinks ids={[r.evidence_id]} open={openEv} />}</div>)}
      <h2>Environment reasoning</h2>
      {(a.env_reasons || []).map((r, i) => <div key={i} className="reason">{r.text}</div>)}
      <h2>Technologies</h2>
      <Table rows={d.technologies} cols={[{ h: "Product", f: (t) => t.product }, { h: "Version", f: (t) => t.version || "-" }, { h: "Conf.", f: (t) => num(t.confidence, 2) }, { h: "How", f: (t) => t.context?.how }]} />
      <h2>Findings</h2>
      <Table rows={d.findings} onRow={openFinding} cols={[{ h: "ID", f: (f) => f.cve }, { h: "Status", f: (f) => <Badge v={f.status} /> }, { h: "Risk", f: (f) => <Badge v={f.band}>{f.risk}</Badge> }]} />
      <h2>Third parties used</h2>
      <Table rows={d.third_parties} cols={[{ h: "Name", f: (t) => t.name }, { h: "Category", f: (t) => t.category }, { h: "Risk", f: (t) => t.risk }]} />
    </Drawer>
  );
}

function Vulns({ rows, openFinding }) {
  const [mode, setMode] = useState("reported");
  const filt = { reported: (f) => ["confirmed", "likely"].includes(f.status), uncertain: (f) => f.status === "uncertain", rejected: (f) => f.status === "rejected", all: () => true }[mode];
  const shown = (rows || []).filter(filt);
  return (
    <div className="panel">
      <div className="chips" style={{ marginBottom: 10 }}>
        {[["reported", "Reported"], ["uncertain", "Needs verification"], ["rejected", "Rejected by evidence"], ["all", "All candidates"]].map(([k, l]) => <button key={k} className={`btn ${mode === k ? "on" : ""}`} onClick={() => setMode(k)}>{l} ({(rows || []).filter({ reported: (f) => ["confirmed", "likely"].includes(f.status), uncertain: (f) => f.status === "uncertain", rejected: (f) => f.status === "rejected", all: () => true }[k]).length})</button>)}
      </div>
      <Table rows={shown} onRow={openFinding} cols={[
        { h: "ID", f: (f) => <>{f.cve} {f.kev && <Badge v="kev">KEV</Badge>}</> }, { h: "Asset", f: (f) => f.asset },
        { h: "Component", f: (f) => `${f.product} ${f.version || ""}` }, { h: "Status", f: (f) => <Badge v={f.status} /> },
        { h: "Conf.", f: (f) => num(f.confidence, 2) }, { h: "CVSS", f: (f) => f.cvss ?? "-" }, { h: "EPSS", f: (f) => f.epss !== null ? num(f.epss, 3) : "-" },
        { h: "Risk", f: (f) => <Badge v={f.band}>{f.risk}</Badge> }, { h: "Source", f: (f) => f.source }]} />
    </div>
  );
}

function ThirdParties({ rows, openEv }) {
  const [sel, setSel] = useState(null);
  return (
    <>
      <div className="panel">
        <Table rows={rows} onRow={setSel} cols={[
          { h: "Third party", f: (t) => t.name }, { h: "Category", f: (t) => t.category }, { h: "Used by", f: (t) => [...new Set(t.used_by.map((u) => u.asset))].join(", ") },
          { h: "Blast radius", f: (t) => num(t.blast_radius, 2) }, { h: "Risk", f: (t) => <Badge v={t.band}>{t.risk}</Badge> },
          { h: "Signals", f: (t) => <span className="muted">{t.signals.map((s) => s.signal.replace(/_/g, " ")).join(", ") || "-"}</span> }]} />
      </div>
      {sel && (
        <Drawer title={sel.name} onClose={() => setSel(null)}>
          <p>{sel.risk_explanation}</p>
          <h2>Signals</h2>{sel.signals.map((s, i) => <div key={i} className="reason"><b>{s.signal.replace(/_/g, " ")}</b> (+{s.weight}) {s.detail}</div>)}
          <h2>Attack paths</h2>{sel.attack_paths.map((p, i) => <div key={i} className="reason">{p.explanation}</div>)}
          <h2>Evidence</h2><EvidenceLinks ids={sel.evidence_ids} open={openEv} />
        </Drawer>
      )}
    </>
  );
}

function Graph({ openAsset }) {
  const ref = useRef(null);
  const [g, setG] = useState(null);
  const [rej, setRej] = useState(false);
  const [sel, setSel] = useState(null);
  useEffect(() => { get(`/graph?include_rejected=${rej}`).then(setG); }, [rej]);
  useEffect(() => {
    if (!g || !ref.current) return;
    const bandColor = { critical: "#ff5d5d", high: "#ff9f45", medium: "#f2cc60", low: "#5fb878" };
    const typeColor = { org: "#ffffff", asset: "#3fb8af", decoy: "#555e6b", technology: "#6ea8fe", vulnerability: "#ff5d5d", third_party: "#c792ea", service: "#f2cc60", api: "#82aaff" };
    const cy = cytoscape({
      container: ref.current,
      elements: [...g.nodes.map((n) => ({ data: n })), ...g.edges.map((e, i) => ({ data: { id: `e${i}`, ...e } }))],
      style: [
        { selector: "node", style: { label: "data(label)", color: "#e6edf3", "font-size": 9, "text-valign": "bottom", "text-margin-y": 3, "background-color": (n) => (n.data("band") && n.data("type") !== "technology" ? bandColor[n.data("band")] : typeColor[n.data("type")] || "#888"), width: (n) => ({ org: 34, asset: 26, service: 22, third_party: 24, vulnerability: 12, technology: 12, api: 14, decoy: 16 }[n.data("type")] || 14), "border-width": (n) => (n.data("shadow") ? 3 : 0), "border-color": "#7c4dff" } },
        { selector: "edge", style: { width: 1.2, "line-color": "#3a4656", "target-arrow-color": "#3a4656", "target-arrow-shape": "triangle", "curve-style": "bezier", "arrow-scale": 0.7 } },
        { selector: "edge[kind = 'supplies']", style: { "line-color": "#c792ea", "target-arrow-color": "#c792ea", "line-style": "dashed" } },
        { selector: "edge[kind = 'supports']", style: { "line-color": "#f2cc60", "target-arrow-color": "#f2cc60" } },
        { selector: ".dim", style: { opacity: 0.12 } },
        { selector: ".hl", style: { "line-color": "#ffffff", "target-arrow-color": "#ffffff", width: 2.5 } },
      ],
      layout: { name: "cose", animate: false, nodeRepulsion: 9000, idealEdgeLength: 70, padding: 20 },
    });
    cy.on("tap", "node", (ev) => {
      const n = ev.target;
      cy.elements().addClass("dim");
      const nb = n.closedNeighborhood().union(n.predecessors()).union(n.successors());
      nb.removeClass("dim");
      nb.edges().addClass("hl");
      setSel(n.data());
    });
    cy.on("tap", (ev) => { if (ev.target === cy) { cy.elements().removeClass("dim hl"); setSel(null); } });
    return () => cy.destroy();
  }, [g]);
  return (
    <>
      <div className="panel">
        <div className="top"><h2 style={{ margin: 0, flex: 1 }}>Digital attack surface graph</h2>
          <label className="muted"><input type="checkbox" checked={rej} onChange={(e) => setRej(e.target.checked)} /> show rejected lookalike domains</label></div>
        <div className="legend muted" style={{ marginBottom: 8 }}>
          {[["#ffffff", "organisation"], ["#3fb8af", "asset"], ["#6ea8fe", "technology"], ["#ff5d5d", "vulnerability"], ["#c792ea", "third party"], ["#f2cc60", "business service"], ["#82aaff", "API"]].map(([c, l]) => <span key={l}><i style={{ background: c }} />{l}</span>)}
          <span>(purple ring = shadow asset; red/orange fill = risk band; click a node to trace paths)</span>
        </div>
        <div id="cy" ref={ref} />
        {sel && <div className="muted" style={{ marginTop: 8 }}><b>{sel.label}</b> ({sel.type}){sel.risk !== undefined ? `, risk ${sel.risk}` : ""}{sel.type === "asset" && <> <button className="btn" onClick={() => openAsset(sel.label)}>Open evidence</button></>}</div>}
      </div>
      <div className="panel"><h2>Supply-chain attack paths (third party to business service)</h2>
        <Table rows={g?.attack_paths} cols={[{ h: "Risk", f: (p) => <Badge v={p.band}>{p.risk}</Badge> }, { h: "Path", f: (p) => `${p.third_party}  ->  ${p.asset}  ->  ${p.service}` }, { h: "Explanation", f: (p) => <span className="muted">{p.explanation}</span> }]} /></div>
    </>
  );
}


function Plan({ plan, openAsset }) {
  if (!plan) return null;
  const top3 = plan.steps[2] || plan.steps[plan.steps.length - 1];
  return (
    <>
      <div className="cards">
        <div className="card"><h3>Total risk points today</h3><div className="big">{plan.total_points}</div><div className="muted">sum of asset risk, same formula as the scan</div></div>
        <div className="card"><h3>After the top {top3 ? top3.rank : 0} fixes</h3><div className="big">{top3 ? `${top3.cumulative_pct}% removed` : "-"}</div><div className="muted">{top3 ? `${top3.residual_points} points remain` : ""}</div></div>
      </div>
      <div className="panel">
        <h2>Do these first</h2>
        <Table rows={plan.steps} onRow={(r) => openAsset(r.asset)} cols={[
          { h: "#", f: (r) => r.rank }, { h: "Action", f: (r) => <b>{r.action}</b> },
          { h: "Resolves", f: (r) => <span className="muted">{r.resolves.length} finding(s){r.kev ? `, ${r.kev} in KEV` : ""}: {r.resolves.slice(0, 3).join(", ")}{r.resolves.length > 3 ? "..." : ""}</span> },
          { h: "Risk removed", f: (r) => r.risk_removed },
          { h: "Cumulative", f: (r) => <div style={{ minWidth: 150 }}><div className="bar"><div style={{ width: `${r.cumulative_pct}%`, background: "var(--accent)" }} /></div>{r.cumulative_pct}%</div> }]} />
        <p className="muted">Method: {plan.method}. Each action removes every reported finding for one component on one asset (or one configuration finding), then asset risk is recomputed with the same noisy-OR as the scan. It is a ranking aid, not a promise of the real-world effect.</p>
      </div>
    </>
  );
}

function Evaluation() {
  const [m, setM] = useState(null);
  const [err, setErr] = useState(null);
  useEffect(() => { get("/metrics").then(setM).catch((e) => setErr(String(e))); }, []);
  if (err) return <div className="panel err">{err}</div>;
  if (!m) return null;
  const c = m.cve_mapping;
  const rows = [["A. Version match only (baseline)", c.A_rules_only_version_match], ["B. + prerequisite rules", c.B_plus_prerequisite_rules], ["C. + evidence-bound AI judge", c.C_plus_ai_judge]];
  const simple = [["Discovery + attribution", m.discovery_and_attribution], ["Shadow assets", m.shadow_assets], ["API inventory", m.api_inventory], ["Third-party discovery", m.third_party_discovery]];
  return (
    <>
      <div className="panel"><h2>CVE mapping ablation (lab estate, {c.candidates} candidates)</h2>
        <Table rows={rows} cols={[{ h: "Stage", f: (r) => r[0] }, { h: "TP", f: (r) => r[1].tp }, { h: "FP", f: (r) => r[1].fp }, { h: "FN", f: (r) => r[1].fn }, { h: "Precision", f: (r) => r[1].precision }, { h: "Recall", f: (r) => r[1].recall }, { h: "F1", f: (r) => r[1].f1 }, { h: "FP rate", f: (r) => r[1].false_positive_rate }]} />
        <p className="muted">Judge verdicts: {JSON.stringify(c.judge_verdicts)}. True positives lost to "uncertain": {c.judge_uncertain_true_positives_lost.length ? c.judge_uncertain_true_positives_lost.join(", ") : "none"}.</p></div>
      {c.held_out && (
        <div className="panel"><h2>Held-out judge test ({c.held_out.n} candidates, frozen prompt, labels fixed first)</h2>
          <Table rows={[["Version match only", c.held_out.A_rules_only_version_match], ["+ evidence-bound judge", c.held_out.C_plus_ai_judge]]} cols={[{ h: "Stage", f: (r) => r[0] }, { h: "TP", f: (r) => r[1].tp }, { h: "FP", f: (r) => r[1].fp }, { h: "FN", f: (r) => r[1].fn }, { h: "Precision", f: (r) => r[1].precision }, { h: "Recall", f: (r) => r[1].recall }]} />
          <p className="muted">The judge falsely confirms the Debian-banner host (backported fix). Prompt v2 probably over-corrected v1's all-uncertain failure. Reported, not tuned away.</p></div>
      )}
      {m.hard_cases && (
        <div className="panel"><h2>Hard cases (adversarial, expected outcome fixed in advance)</h2>
          <Table rows={Object.entries(m.hard_cases)} cols={[{ h: "Case", f: (r) => r[0].replace(/_/g, " ") }, { h: "Result", f: (r) => <Badge v={r[1].pass ? "low" : "critical"}>{r[1].pass ? "PASS" : "FAIL"}</Badge> }, { h: "Observed", f: (r) => r[1].observed }, { h: "Why hard", f: (r) => <span className="muted">{r[1].why}</span> }]} />
          <p className="muted">Three of these passed only after fixes designed from the first-run failures (see eval/HARD_BASELINE.md), so that part is tuned on the same cases. The three failures are unresolved and shown as they are.</p></div>
      )}
      <div className="panel"><h2>Other metrics</h2>
        <Table rows={simple} cols={[{ h: "Capability", f: (r) => r[0] }, { h: "Precision", f: (r) => r[1].precision }, { h: "Recall", f: (r) => r[1].recall }, { h: "TP/FP/FN", f: (r) => `${r[1].tp}/${r[1].fp}/${r[1].fn}` }]} />
        <ul>
          <li>Attribution Brier score {m.attribution_brier_score}; decoys wrongly attributed: {m.decoys.decoys_wrongly_attributed.length}</li>
          <li>Environment accuracy: lab hosts {m.environment_classification_lab.accuracy}, held-out hostnames {m.environment_classification_heldout_hostnames.accuracy}</li>
          <li>Technology detection accuracy {m.technology_detection.accuracy}</li>
          <li>Risk ranking: top-3 overlap with reviewer {m.risk_ranking.top3_overlap_with_reviewer}/3; same CVEs, higher criticality ranks higher: {String(m.risk_ranking.monotonicity_netbanking_above_uat)}</li>
          <li>Continuous monitoring: all planted changes detected in one cycle: {String(m.continuous_monitoring.all_detected)} ({m.continuous_monitoring.seconds_to_detect} s)</li>
          <li>Evidence integrity: {m.evidence_integrity.reported_findings} reported findings, {m.evidence_integrity.without_evidence} without evidence</li>
        </ul>
        <p className="muted">The lab is synthetic. These numbers measure the pipeline against planted ground truth, not field accuracy.</p></div>
    </>
  );
}

export default function App() {
  const [tab, setTab] = useState("Overview");
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState("");
  const [rev, setRev] = useState(0);
  const [data, setData] = useState({});
  const [drawer, setDrawer] = useState(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    setErr("");
    const load = async () => {
      try {
        const [overview, assets, apis, infra, vulns, tps, shadow, changes, techs, plan, ledger] = await Promise.all(
          ["/overview", "/assets", "/apis", "/infrastructure", "/vulnerabilities", "/thirdparties", "/shadow", "/changes", "/technologies", "/plan", "/ledger"].map(get));
        setData({ overview, assets, apis, infra, vulns, tps, shadow, changes, techs, plan, ledger });
      } catch (e) { setErr(String(e.message || e)); }
    };
    load();
  }, [rev]);

  const act = async (label, path) => {
    setBusy(label); setMsg("");
    try { const r = await post(path); setMsg(label + " done"); setRev((x) => x + 1); return r; }
    catch (e) { setMsg(String(e.message || e)); } finally { setBusy(""); }
  };

  const openEv = (id) => setDrawer({ kind: "ev", id });
  const openAsset = (name) => setDrawer({ kind: "asset", name });
  const openFinding = (f) => setDrawer({ kind: "finding", f });
  const close = () => setDrawer(null);
  const d = data;

  return (
    <div className="app">
      <aside className="side">
        <div className="brand">Trust<span>Surface</span></div>
        <div className="nav">{TABS.map((t) => <button key={t} className={tab === t ? "on" : ""} onClick={() => { setTab(t); setDrawer(null); }}>{t}</button>)}</div>
      </aside>
      <main className="main">
        <div className="top">
          <h1>{tab}</h1>
          <span className="muted">{msg}</span>
          {!STATIC && <>
          <button className="btn primary" disabled={!!busy} onClick={() => act("Scan", "/scan")}>{busy === "Scan" ? "Scanning..." : "Run scan"}</button>
          <button className="btn" disabled={!!busy} onClick={() => act("Estate changed", "/lab/apply")}>Lab: simulate change</button>
          <button className="btn" disabled={!!busy} onClick={() => act("Estate reset", "/lab/reset")}>Lab: reset</button></>}
        </div>
        {STATIC && <div className="panel"><b>Recorded demo.</b> This page is a frozen snapshot of a real run on the fictional lab estate: baseline scan, then a simulated change and rescan. Clone the repo to run scans yourself.</div>}
        {err && <div className="panel err">{err}. Run a scan first (button above) if the database is empty.</div>}
        {tab === "Overview" && <Overview data={d.overview} openAsset={openAsset} openEv={openEv} />}
        {tab === "Overview" && d.ledger && <div className="panel"><b>Evidence ledger: </b>{d.ledger.entries} entries, hash chain {d.ledger.ok ? <Badge v="low">verified</Badge> : <Badge v="critical">BROKEN at #{d.ledger.first_bad_id}</Badge>} <span className="muted">head {d.ledger.head.slice(0, 16)}... Every finding links to a sealed observation; edit any row and every later hash fails.</span></div>}
        {tab === "Fix-first plan" && <Plan plan={d.plan} openAsset={openAsset} />}
        {tab === "Assets" && <Assets rows={d.assets} openAsset={openAsset} />}
        {tab === "APIs" && <div className="panel"><Table rows={d.apis} empty="No APIs discovered." cols={[
          { h: "Asset", f: (r) => r.asset }, { h: "Type", f: (r) => r.kind.toUpperCase() }, { h: "Version", f: (r) => r.version || "-" }, { h: "Authentication", f: (r) => r.auth },
          { h: "Docs exposed", f: (r) => (r.doc_exposed ? "yes" : "no") }, { h: "Risk notes", f: (r) => <span className="muted">{r.risk_notes.join("; ")}</span> }, { h: "Evidence", f: (r) => <EvidenceLinks ids={r.evidence_ids} open={openEv} /> }]} />
          <h2 style={{ marginTop: 18 }}>Technologies detected</h2>
          <Table rows={d.techs} cols={[{ h: "Asset", f: (r) => r.asset }, { h: "Product", f: (r) => r.product }, { h: "Category", f: (r) => r.category }, { h: "Version", f: (r) => r.version || "-" }, { h: "Confidence", f: (r) => num(r.confidence, 2) }, { h: "Evidence", f: (r) => <><span className="muted">{r.context?.how} </span><EvidenceLinks ids={r.evidence_ids} open={openEv} /></> }]} /></div>}
        {tab === "Infrastructure" && <div className="panel"><Table rows={d.infra} cols={[
          { h: "Host", f: (r) => r.name }, { h: "IP", f: (r) => r.ip || (r.cname || []).join(", ") || "-" }, { h: "ASN", f: (r) => r.asn || "-" }, { h: "TLS", f: (r) => r.tls?.version || "-" },
          { h: "ALPN", f: (r) => (r.tls?.alpn || []).join(", ") || "-" }, { h: "Cert issuer", f: (r) => r.certificate?.issuer || "-" }, { h: "Cert expires", f: (r) => r.certificate?.not_after || "-" },
          { h: "CDN/WAF", f: (r) => r.cdn_waf || "none seen" }, { h: "Ports", f: (r) => (r.ports || []).join(", ") || "-" }, { h: "HSTS / CSP", f: (r) => `${r.hsts ? "yes" : "no"} / ${r.csp ? "yes" : "no"}` }]} /></div>}
        {tab === "Vulnerabilities" && <Vulns rows={d.vulns} openFinding={openFinding} />}
        {tab === "Third parties" && <ThirdParties rows={d.tps} openEv={openEv} />}
        {tab === "Shadow" && d.shadow && <>
          <div className="panel"><h2>Shadow assets (attributed, not in the declared inventory)</h2><Table rows={d.shadow.shadow} onRow={(r) => openAsset(r.name)} empty="No shadow assets." cols={[
            { h: "Asset", f: (r) => r.name }, { h: "Environment", f: (r) => r.env }, { h: "Owner prob.", f: (r) => num(r.attribution, 2) }, { h: "Risk", f: (r) => <Badge v={r.band}>{r.risk}</Badge> }, { h: "Found via", f: (r) => (r.infra?.sources || []).join(", ") }]} /></div>
          <div className="panel"><h2>Historical names (no longer resolve)</h2><Table rows={d.shadow.historical} empty="None." cols={[{ h: "Name", f: (r) => r.name }, { h: "Owner prob.", f: (r) => num(r.attribution, 2) }]} /></div>
          <div className="panel"><h2>Rejected lookalike candidates (not attributed)</h2><Table rows={d.shadow.rejected_lookalikes} onRow={(r) => openAsset(r.name)} empty="None." cols={[{ h: "Name", f: (r) => r.name }, { h: "Owner prob.", f: (r) => num(r.attribution, 2) }, { h: "Top reason", f: (r) => <span className="muted">{(r.attribution_reasons || []).filter((x) => x.weight < 0).map((x) => x.text).join("; ") || "-"}</span> }]} /></div>
        </>}
        {tab === "Changes" && <div className="panel"><Table rows={d.changes} empty="No changes yet. Run a scan, click 'Lab: simulate change', then run another scan." cols={[
          { h: "Scan", f: (r) => `#${r.scan_id}` }, { h: "Severity", f: (r) => <Badge v={r.severity === "info" ? "info" : r.severity}>{r.severity}</Badge> }, { h: "Change", f: (r) => r.kind.replace(/_/g, " ") },
          { h: "Subject", f: (r) => r.subject }, { h: "Detail", f: (r) => <span className="muted">{JSON.stringify(r.detail)}</span> }]} /></div>}
        {tab === "Graph" && <Graph openAsset={openAsset} />}
        {tab === "Evaluation" && <Evaluation />}
      </main>
      {drawer?.kind === "ev" && <EvidenceDrawer id={drawer.id} onClose={close} />}
      {drawer?.kind === "asset" && <AssetDrawer name={drawer.name} onClose={close} openEv={openEv} openFinding={openFinding} />}
      {drawer?.kind === "finding" && <FindingDrawer f={drawer.f} onClose={close} openEv={openEv} />}
    </div>
  );
}
