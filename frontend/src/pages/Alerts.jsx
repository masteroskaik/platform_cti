import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, download } from "../api";
import { useAuth } from "../auth";
import { ACTION_LABELS, EmptyState, ErrorNote, formatDateTime, Loading, Pagination, RelationList, ScoreChip, ScorePanel, SeverityBadge } from "../ui";

const STATUS = { open: "Ouverte", acknowledged: "Prise en compte", resolved: "Résolue", false_positive: "Faux positif" };
const PAGE = 20;

export function Alerts() {
  const { hasRole } = useAuth();
  const [filters, setFilters] = useState({ status: "open", severity: "" });
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState(null);
  const [rules, setRules] = useState([]);
  const [error, setError] = useState(null);

  useEffect(() => {
    api("/alerts", { params: { ...filters, limit: PAGE, offset } }).then(setData).catch(setError);
  }, [filters, offset]);
  useEffect(() => { api("/alert-rules").then(setRules).catch(() => {}); }, []);

  async function patchRule(code, body) {
    try {
      await api(`/alert-rules/${code}`, { method: "PATCH", body });
      setRules(await api("/alert-rules"));
    } catch (e) { setError(e); }
  }

  return (
    <>
      <div className="page-head"><div><h1>Alertes</h1><p>Chaque alerte indique pourquoi elle existe, son score expliqué et les actions recommandées.</p></div></div>
      <ErrorNote error={error} />
      <section className="panel" style={{ marginBottom: 18 }}>
        <div className="filters">
          <label>Statut
            <select value={filters.status} onChange={(e) => { setOffset(0); setFilters({ ...filters, status: e.target.value }); }}>
              <option value="">Tous</option>{Object.entries(STATUS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </label>
          <label>Gravité
            <select value={filters.severity} onChange={(e) => { setOffset(0); setFilters({ ...filters, severity: e.target.value }); }}>
              <option value="">Toutes</option><option value="critical">Critique</option><option value="high">Élevée</option><option value="medium">Moyenne</option><option value="low">Faible</option>
            </select>
          </label>
        </div>
        {!data ? <Loading /> : data.items.length === 0 ? (
          <EmptyState title="Aucune alerte">Les alertes apparaissent quand une CVE exploitée touche un actif ou qu'un indicateur est retrouvé dans les journaux.</EmptyState>
        ) : (
          <>
            <div className="table-wrap"><table>
              <thead><tr><th>Alerte</th><th>Gravité</th><th>Score</th><th>Actif</th><th>Statut</th><th>Créée</th></tr></thead>
              <tbody>{data.items.map((a) => (
                <tr key={a.id} className={`rail sev-${a.severity}`}>
                  <td><Link to={`/alerts/${a.id}`}><strong>{a.title}</strong></Link><div className="muted mono">ALERT-{a.id}{a.is_demo && " · démonstration"}</div></td>
                  <td><SeverityBadge severity={a.severity} /></td>
                  <td><ScoreChip score={a.score} /></td>
                  <td>{a.hostname || "—"}</td>
                  <td>{STATUS[a.status]}</td>
                  <td>{formatDateTime(a.created_at)}</td>
                </tr>))}</tbody>
            </table></div>
            <Pagination total={data.total} limit={PAGE} offset={offset} onChange={setOffset} />
          </>
        )}
      </section>

      <section className="panel">
        <header><h2>Règles de génération</h2></header>
        <div className="table-wrap"><table>
          <thead><tr><th>Règle</th><th>Description</th><th>Score minimal</th><th>Active</th></tr></thead>
          <tbody>{rules.map((r) => (
            <tr key={r.code}>
              <td><strong>{r.label}</strong></td><td className="muted">{r.description}</td>
              <td>{hasRole("admin") && r.code === "vuln_on_asset" ? <input type="number" min="0" max="100" defaultValue={r.min_score} style={{ width: 90 }} onBlur={(e) => Number(e.target.value) !== r.min_score && patchRule(r.code, { min_score: Number(e.target.value) })} /> : <span className="mono">{r.min_score}</span>}</td>
              <td><button className="btn" disabled={!hasRole("admin")} onClick={() => patchRule(r.code, { enabled: !r.enabled })}>{r.enabled ? "Active" : "Désactivée"}</button></td>
            </tr>))}</tbody>
        </table></div>
      </section>
    </>
  );
}

export function AlertDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { hasRole } = useAuth();
  const [a, setA] = useState(null);
  const [error, setError] = useState(null);
  const [info, setInfo] = useState(null);
  const load = useCallback(() => api(`/alerts/${id}`).then(setA).catch(setError), [id]);
  useEffect(() => { load(); }, [load]);

  async function run(fn, success) {
    setError(null); setInfo(null);
    try { await fn(); if (success) setInfo(success); await load(); } catch (e) { setError(e); }
  }
  if (error && !a) return <><ErrorNote error={error} /><Link to="/alerts">Retour aux alertes</Link></>;
  if (!a) return <Loading />;
  const analyst = hasRole("admin", "cti_analyst", "soc_analyst");

  return (
    <div className="stack">
      <div>
        <Link to="/alerts">← Alertes</Link>
        <div className="page-head" style={{ marginTop: 10, marginBottom: 0 }}>
          <div>
            <h1>{a.title}</h1>
            <div className="row gap-sm wrap" style={{ marginTop: 8 }}>
              <SeverityBadge severity={a.severity} /><ScoreChip score={a.score} /><span className="muted mono">ALERT-{a.id}</span>
              {a.thehive_case_id && <span className="badge status-success">Transmise à TheHive</span>}
            </div>
          </div>
          <div className="row gap-sm wrap">
            {analyst && (
              <select aria-label="Statut" value={a.status} onChange={(e) => run(() => api(`/alerts/${a.id}`, { method: "PATCH", body: { status: e.target.value } }))}>
                {Object.entries(STATUS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            )}
            {hasRole("admin", "soc_analyst") && <button className="btn" onClick={() => run(() => api(`/alerts/${a.id}/thehive`, { method: "POST" }), "Alerte transmise à TheHive.")}>Envoyer à TheHive</button>}
            <button className="btn" onClick={() => run(async () => { const r = await api("/reports", { method: "POST", body: { kind: "alerte", alert_id: a.id } }); await download(`/reports/${r.id}/download`, `alerte-${a.id}.pdf`, { format: "pdf" }); }, "Rapport PDF généré.")}>Rapport PDF</button>
            {a.entity_type && <button className="btn" onClick={() => navigate(`/graph?type=${a.entity_type}&id=${a.entity_id}`)}>Voir le graphe</button>}
          </div>
        </div>
      </div>
      <ErrorNote error={error} />
      {info && <div className="note info" role="status">{info}</div>}
      <section className="panel"><header><h2>Pourquoi cette alerte</h2></header><div className="body"><p style={{ maxWidth: "80ch" }}>{a.description}</p></div></section>
      <section className="panel">
        <header><h2>Actions recommandées</h2><span className="muted">Aucune action n'est exécutée automatiquement.</span></header>
        <ul className="actions-list body">
          {a.recommendations.map((r, i) => (
            <li key={i}><span className="badge status-running">{ACTION_LABELS[r.type] || r.type}</span>
              <span>{r.action}{r.requires_validation && <span className="muted"> — validation humaine requise</span>}</span></li>))}
        </ul>
      </section>
      <ScorePanel detail={a.score_detail} />
      <section className="panel"><header><h2>Relations et justifications</h2></header><div className="body"><RelationList relations={a.relations} /></div></section>
    </div>
  );
}
