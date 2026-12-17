import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { EmptyState, ErrorNote, formatDay, ScoreChip, TACTIC_LABELS } from "../ui";

const EMPTY = { q: "", kinds: ["ioc", "vulnerability", "technique"], ioc_type: "", source: "", min_score: "", tactic: "", since: "", until: "", mode: "hybrid" };
const KIND_LABELS = { ioc: "Indicateur", vulnerability: "Vulnérabilité", technique: "Technique" };
const MATCH = { text: "texte", semantic: "sémantique", both: "texte + sémantique" };

function linkFor(r) {
  return r.kind === "ioc" ? `/iocs/${r.key}` : r.kind === "vulnerability" ? `/vulnerabilities/${r.key}` : `/mitre?t=${r.key}`;
}

export default function Hunting() {
  const { hasRole } = useAuth();
  const [f, setF] = useState(EMPTY);
  const [res, setRes] = useState(null);
  const [picked, setPicked] = useState({});
  const [invs, setInvs] = useState([]);
  const [error, setError] = useState(null);
  const [info, setInfo] = useState(null);
  const canSave = hasRole("admin", "cti_analyst", "soc_analyst");

  const loadInvs = () => api("/investigations").then(setInvs).catch(() => {});
  useEffect(() => { loadInvs(); }, []);

  async function search(event) {
    event?.preventDefault();
    setError(null); setPicked({});
    try {
      setRes(await api("/hunting/search", { params: { q: f.q, kinds: f.kinds.join(","), ioc_type: f.ioc_type, source: f.source, min_score: f.min_score, tactic: f.tactic, since: f.since, until: f.until, mode: f.mode, limit: 40 } }));
    } catch (e) { setError(e); }
  }
  const toggleKind = (k) => setF({ ...f, kinds: f.kinds.includes(k) ? f.kinds.filter((x) => x !== k) : [...f.kinds, k] });

  async function save() {
    const title = window.prompt("Nom de l'investigation :", f.q ? `Recherche : ${f.q}` : "Nouvelle investigation");
    if (!title) return;
    const findings = (res?.items || []).filter((r) => picked[`${r.kind}:${r.key}`]).map((r) => ({ kind: r.kind, key: r.key, title: r.title }));
    try { await api("/investigations", { method: "POST", body: { title, query: f, findings } }); setInfo("Investigation enregistrée."); loadInvs(); } catch (e) { setError(e); }
  }
  async function open(id) {
    try { const inv = await api(`/investigations/${id}`); setF({ ...EMPTY, ...inv.query }); setRes({ items: inv.findings.map((x) => ({ ...x, match: "text", snippet: "Résultat enregistré", score: null })), semantic: false }); setInfo(`Investigation « ${inv.title} » chargée.`); } catch (e) { setError(e); }
  }

  return (
    <>
      <div className="page-head"><div><h1>Chasse aux menaces</h1><p>Recherche croisée dans les indicateurs, les vulnérabilités et les techniques ATT&CK, avec filtres et recherche sémantique.</p></div></div>
      <ErrorNote error={error} />
      {info && <div className="note info" role="status">{info}</div>}
      <div className="grid-2">
        <div className="stack">
          <form className="panel" onSubmit={search}>
            <div className="filters">
              <label className="grow">Recherche<input type="search" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} placeholder="ex. brute force, Cobalt Strike, apache…" /></label>
              <label>Mode<select value={f.mode} onChange={(e) => setF({ ...f, mode: e.target.value })}><option value="hybrid">Hybride</option><option value="text">Texte</option><option value="semantic">Sémantique</option></select></label>
            </div>
            <div className="filters">
              {Object.entries(KIND_LABELS).map(([k, l]) => <label key={k} className="check"><input type="checkbox" checked={f.kinds.includes(k)} onChange={() => toggleKind(k)} />{l}s</label>)}
              <label>Type d'indicateur<select value={f.ioc_type} onChange={(e) => setF({ ...f, ioc_type: e.target.value })}><option value="">Tous</option>{["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email"].map((t) => <option key={t}>{t}</option>)}</select></label>
              <label>Source<input type="text" value={f.source} onChange={(e) => setF({ ...f, source: e.target.value })} placeholder="threatfox…" /></label>
              <label>Score minimal<input type="number" min="0" max="100" value={f.min_score} onChange={(e) => setF({ ...f, min_score: e.target.value })} /></label>
              <label>Tactique ATT&CK<select value={f.tactic} onChange={(e) => setF({ ...f, tactic: e.target.value })}><option value="">Toutes</option>{Object.entries(TACTIC_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
              <label>Depuis<input type="text" value={f.since} onChange={(e) => setF({ ...f, since: e.target.value })} placeholder="AAAA-MM-JJ" pattern="\d{4}-\d{2}-\d{2}|" /></label>
              <label>Jusqu'au<input type="text" value={f.until} onChange={(e) => setF({ ...f, until: e.target.value })} placeholder="AAAA-MM-JJ" pattern="\d{4}-\d{2}-\d{2}|" /></label>
              <button className="btn primary">Rechercher</button>
            </div>
          </form>
          <section className="panel">
            <header><h2>Résultats</h2>{canSave && res?.items.length > 0 && <button className="btn" onClick={save}>Enregistrer dans une investigation</button>}</header>
            {!res ? <EmptyState title="Lancez une recherche" /> : res.items.length === 0 ? <EmptyState title="Aucun résultat">Essayez moins de filtres ou le mode sémantique.</EmptyState> : (
              <div className="table-wrap"><table>
                <thead><tr>{canSave && <th></th>}<th>Type</th><th>Résultat</th><th>Score</th><th>Source</th><th>Date</th><th>Correspondance</th></tr></thead>
                <tbody>{res.items.map((r) => (
                  <tr key={`${r.kind}:${r.key}`}>
                    {canSave && <td><input type="checkbox" aria-label="Retenir" checked={!!picked[`${r.kind}:${r.key}`]} onChange={(e) => setPicked({ ...picked, [`${r.kind}:${r.key}`]: e.target.checked })} /></td>}
                    <td>{KIND_LABELS[r.kind]}</td>
                    <td style={{ maxWidth: 420 }}><Link to={linkFor(r)}><strong>{r.title}</strong></Link><div className="muted cell-desc">{r.snippet}</div></td>
                    <td><ScoreChip score={r.score} /></td><td>{r.source}</td><td>{r.date ? formatDay(r.date) : "—"}</td><td>{MATCH[r.match]}</td>
                  </tr>))}</tbody>
              </table></div>
            )}
            {res && !res.semantic && f.mode !== "text" && <p className="muted body">Recherche sémantique indisponible (aucune clé d'embeddings) : résultats en texte intégral.</p>}
          </section>
        </div>
        <section className="panel">
          <header><h2>Investigations</h2></header>
          {invs.length === 0 ? <EmptyState title="Aucune investigation" /> : (
            <ul className="list-plain body">{invs.map((i) => (
              <li key={i.id}><button className="chip" onClick={() => open(i.id)}>{i.title}</button><div className="muted">{i.author} · {i.findings_count} élément(s) · {formatDay(i.updated_at)}</div></li>))}</ul>
          )}
        </section>
      </div>
    </>
  );
}
