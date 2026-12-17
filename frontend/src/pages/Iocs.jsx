import { useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { EmptyState, ErrorNote, formatDateTime, Loading, Pagination, RelationList, ScoreChip, ScorePanel, useDebounced } from "../ui";

const PAGE = 25;
const TYPES = ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email"];

export function Iocs() {
  const [params, setParams] = useSearchParams();
  const type = params.get("type") || "";
  const status = params.get("status") || "active";
  const offset = Number(params.get("offset") || 0);
  const [search, setSearch] = useState(params.get("q") || "");
  const q = useDebounced(search);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  function update(changes) {
    const next = new URLSearchParams(params);
    Object.entries({ offset: 0, ...changes }).forEach(([k, v]) => (v === "" || v === 0 || v == null ? next.delete(k) : next.set(k, String(v))));
    setParams(next, { replace: true });
  }
  useEffect(() => { if (q !== (params.get("q") || "")) update({ q }); /* eslint-disable-next-line */ }, [q]);
  useEffect(() => {
    let live = true;
    api("/iocs", { params: { q: params.get("q"), type, status, limit: PAGE, offset } }).then((d) => live && setData(d)).catch((e) => live && setError(e));
    return () => { live = false; };
  }, [params, type, status, offset]);

  return (
    <>
      <div className="page-head"><div><h1>Indicateurs de compromission</h1><p>Adresses, domaines, URL et empreintes issus des sources, classés par score de risque.</p></div></div>
      <section className="panel">
        <div className="filters">
          <label className="grow">Recherche<input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Valeur ou famille de malware" /></label>
          <label>Type<select value={type} onChange={(e) => update({ type: e.target.value })}><option value="">Tous</option>{TYPES.map((t) => <option key={t}>{t}</option>)}</select></label>
          <label>Statut<select value={status} onChange={(e) => update({ status: e.target.value })}><option value="active">Actifs</option><option value="expired">Expirés</option><option value="false_positive">Faux positifs</option><option value="all">Tous</option></select></label>
        </div>
        <ErrorNote error={error} />
        {!data && !error && <Loading />}
        {data && data.items.length === 0 && <EmptyState title="Aucun indicateur">Lancez une collecte ThreatFox ou URLhaus, ou chargez le jeu de démonstration.</EmptyState>}
        {data && data.items.length > 0 && (
          <>
            <div className="table-wrap"><table>
              <thead><tr><th>Score</th><th>Type</th><th>Valeur</th><th>Famille</th><th>Source</th><th>Vu pour la dernière fois</th></tr></thead>
              <tbody>{data.items.map((i) => (
                <tr key={i.id}>
                  <td><ScoreChip score={i.score} /></td><td className="mono">{i.type}</td>
                  <td style={{ wordBreak: "break-all", maxWidth: 380 }}><Link className="mono" to={`/iocs/${i.id}`}>{i.value}</Link>{i.is_demo && <span className="muted"> · démo</span>}</td>
                  <td>{i.malware_family || "—"}</td><td>{i.source}</td><td>{formatDateTime(i.last_seen)}</td>
                </tr>))}</tbody>
            </table></div>
            <Pagination total={data.total} limit={PAGE} offset={offset} onChange={(o) => update({ offset: o })} />
          </>
        )}
      </section>
    </>
  );
}

export function IocDetail() {
  const { id } = useParams();
  const { hasRole } = useAuth();
  const [ioc, setIoc] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const load = () => api(`/iocs/${id}`).then(setIoc).catch(setError);
  useEffect(() => { setIoc(null); load(); /* eslint-disable-next-line */ }, [id]);

  async function act(fn) {
    setBusy(true); setError(null);
    try { await fn(); await load(); } catch (e) { setError(e); } finally { setBusy(false); }
  }
  if (error && !ioc) return <><ErrorNote error={error} /><Link to="/iocs">Retour</Link></>;
  if (!ioc) return <Loading />;
  const canWrite = hasRole("admin", "cti_analyst");

  return (
    <div className="stack">
      <div>
        <Link to="/iocs">← Indicateurs</Link>
        <div className="page-head" style={{ marginTop: 10, marginBottom: 0 }}>
          <div><h1 className="mono" style={{ wordBreak: "break-all" }}>{ioc.value}</h1>
            <div className="row gap-sm wrap" style={{ marginTop: 8 }}><ScoreChip score={ioc.score} /><span className="mono">{ioc.type}</span><span className="badge off">{ioc.status}</span></div></div>
          {canWrite && (
            <div className="row gap-sm wrap">
              <button className="btn" disabled={busy} onClick={() => act(() => api(`/iocs/${id}/enrich`, { method: "POST" }))}>Enrichir</button>
              <button className="btn" disabled={busy} onClick={() => act(() => api(`/iocs/${id}`, { method: "PATCH", body: { status: ioc.status === "false_positive" ? "active" : "false_positive" } }))}>{ioc.status === "false_positive" ? "Réactiver" : "Marquer faux positif"}</button>
            </div>
          )}
        </div>
      </div>
      <ErrorNote error={error} />
      <section className="panel"><header><h2>Détails</h2></header>
        <dl className="facts body" style={{ margin: 0 }}>
          <div><dt>Source</dt><dd>{ioc.source}</dd></div><div><dt>Confiance annoncée</dt><dd>{ioc.confidence}/100</dd></div>
          <div><dt>Type de menace</dt><dd>{ioc.threat_type || "—"}</dd></div><div><dt>Famille de malware</dt><dd>{ioc.malware_family || "—"}</dd></div>
          <div><dt>Première observation</dt><dd>{formatDateTime(ioc.first_seen)}</dd></div><div><dt>Dernière observation</dt><dd>{formatDateTime(ioc.last_seen)}</dd></div>
          <div><dt>Expire le</dt><dd>{formatDateTime(ioc.expires_at)}</dd></div><div><dt>Étiquettes</dt><dd>{ioc.tags?.join(", ") || "—"}</dd></div>
        </dl>
      </section>
      <ScorePanel detail={ioc.score_detail} />
      <section className="panel"><header><h2>Relations et justifications</h2><Link to={`/graph?type=ioc&id=${ioc.id}`}>Voir le graphe</Link></header><div className="body"><RelationList relations={ioc.relations} /></div></section>
      <section className="panel"><header><h2>Enrichissement</h2></header>
        <div className="body stack">
          {ioc.enrichments.length === 0 && <p className="muted">Aucun enrichissement. {canWrite ? "Utilisez « Enrichir » pour interroger le DNS et la géolocalisation." : ""}</p>}
          {ioc.enrichments.map((e) => (
            <div key={e.provider}><strong>{e.provider}</strong> <span className="muted">· {formatDateTime(e.fetched_at)}</span>
              <pre className="mono" style={{ whiteSpace: "pre-wrap", margin: "6px 0" }}>{JSON.stringify(e.data, null, 2)}</pre>
              <p className="muted">Limites : {e.limits}</p></div>))}
        </div>
      </section>
    </div>
  );
}
