import { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { EmptyState, ErrorNote, formatDateTime, Loading } from "../ui";

const SAMPLE_ASSET = `[{"hostname": "srv-web-01", "ip_address": "10.0.0.10", "os_name": "Ubuntu", "os_version": "22.04", "criticality": 4, "is_exposed": true,
  "software": [{"vendor": "apache", "product": "http_server", "version": "2.4.49"}]}]`;

export default function Assets() {
  const { hasRole } = useAuth();
  const isAdmin = hasRole("admin"), canImport = hasRole("admin", "soc_analyst"), canRun = hasRole("admin", "cti_analyst", "soc_analyst");
  const [assets, setAssets] = useState(null);
  const [events, setEvents] = useState(null);
  const [demo, setDemo] = useState(null);
  const [error, setError] = useState(null);
  const [info, setInfo] = useState(null);
  const [busy, setBusy] = useState(false);
  const [kind, setKind] = useState("assets");
  const [payload, setPayload] = useState("");

  const load = useCallback(async () => {
    try {
      const [a, e, d] = await Promise.all([api("/assets"), api("/events", { params: { limit: 15 } }), api("/demo/status")]);
      setAssets(a); setEvents(e); setDemo(d);
    } catch (err) { setError(err); }
  }, []);
  useEffect(() => { load(); }, [load]);

  async function act(fn, message) {
    setBusy(true); setError(null); setInfo(null);
    try { const r = await fn(); setInfo(typeof message === "function" ? message(r) : message); await load(); } catch (e) { setError(e); } finally { setBusy(false); }
  }
  const runAnalysis = () => act(() => api("/analysis/run", { method: "POST" }), (r) => `Analyse terminée : ${r.alerts.created} alerte(s) créée(s), ${r.alerts.updated} mise(s) à jour, ${r.scores.vulnerabilities} vulnérabilité(s) et ${r.scores.iocs} indicateur(s) évalués.`);
  const submit = () => act(async () => {
    let body;
    try { body = JSON.parse(payload); } catch { throw new Error("Le contenu n'est pas du JSON valide."); }
    return api(kind === "assets" ? "/assets/import" : "/events/import", { method: "POST", body });
  }, (r) => `${r.imported} élément(s) importé(s). Lancez l'analyse pour mettre à jour la corrélation.`);
  const onFile = async (e) => { const f = e.target.files?.[0]; if (f) setPayload(await f.text()); };

  return (
    <>
      <div className="page-head">
        <div><h1>Actifs et journaux</h1><p>Le contexte interne qui permet de relier une menace à votre système d'information.</p></div>
        {canRun && <button className="btn primary" disabled={busy} onClick={runAnalysis}>Lancer l'analyse</button>}
      </div>
      <ErrorNote error={error} />
      {info && <div className="note info" role="status">{info}</div>}

      <section className="panel" style={{ marginBottom: 18 }}>
        <header><h2>Actifs inventoriés</h2></header>
        {!assets ? <Loading /> : assets.length === 0 ? <EmptyState title="Aucun actif">Importez votre inventaire ou chargez le jeu de démonstration ci-dessous.</EmptyState> : (
          <div className="table-wrap"><table>
            <thead><tr><th>Actif</th><th>Adresse IP</th><th>Système</th><th>Logiciels</th><th>Criticité</th><th>Exposé</th><th>Alertes ouvertes</th></tr></thead>
            <tbody>{assets.map((a) => (
              <tr key={a.id}><td><strong>{a.hostname}</strong>{a.is_demo && <span className="muted"> · démo</span>}</td><td className="mono">{a.ip_address || "—"}</td><td>{[a.os_name, a.os_version].filter(Boolean).join(" ")}</td>
                <td className="muted">{a.software.map((s) => `${s.product} ${s.version || ""}`).join(", ") || "—"}</td><td className="mono">{a.criticality}/5</td><td>{a.is_exposed ? "oui" : "non"}</td><td className="mono">{a.open_alerts}</td></tr>))}</tbody>
          </table></div>)}
      </section>

      <section className="panel" style={{ marginBottom: 18 }}>
        <header><h2>Derniers événements ({events?.total ?? 0})</h2></header>
        {events && events.items.length > 0 && (
          <div className="table-wrap"><table>
            <thead><tr><th>Date</th><th>Type</th><th>Actif</th><th>Source</th><th>Destination</th><th>Message</th></tr></thead>
            <tbody>{events.items.map((e) => <tr key={e.id}><td>{formatDateTime(e.event_time)}</td><td>{e.log_type}</td><td>{e.hostname || "—"}</td><td className="mono">{e.src_ip || "—"}</td><td className="mono">{e.dst_ip || "—"}</td><td className="muted">{e.message || e.url || "—"}</td></tr>)}</tbody>
          </table></div>)}
      </section>

      <div className="grid-3">
        {canImport && (
          <section className="panel">
            <header><h2>Importer</h2></header>
            <div className="body stack">
              <label>Type de données<select value={kind} onChange={(e) => { setKind(e.target.value); setPayload(""); }}><option value="assets">Actifs (JSON)</option><option value="events">Événements / journaux (JSON)</option></select></label>
              <label>Fichier JSON<input type="file" accept=".json,application/json" onChange={onFile} /></label>
              <label>Contenu<textarea value={payload} onChange={(e) => setPayload(e.target.value)} placeholder={kind === "assets" ? SAMPLE_ASSET : '[{"event_time": "2026-12-01T10:00:00Z", "log_type": "auth", "asset_hostname": "srv-web-01", "src_ip": "198.51.100.7", "message": "Failed password for root"}]'} /></label>
              <button className="btn primary" disabled={busy || !payload.trim()} onClick={submit}>Importer</button>
            </div>
          </section>
        )}
        {isAdmin && (
          <section className="panel">
            <header><h2>Jeu de démonstration</h2></header>
            <div className="body stack">
              <p className="muted">3 actifs, des journaux d'attaque simulés (force brute SSH, serveur C2), 4 indicateurs et 3 CVE réelles. Utile pour la soutenance ; retirez-le ensuite pour ne garder que des données réelles.</p>
              <p>Actuellement : <strong>{demo?.assets ?? 0}</strong> actifs, <strong>{demo?.events ?? 0}</strong> événements, <strong>{demo?.iocs ?? 0}</strong> indicateurs, <strong>{demo?.alerts ?? 0}</strong> alertes de démonstration.</p>
              <div className="row gap-sm"><button className="btn primary" disabled={busy} onClick={() => act(() => api("/demo/load", { method: "POST" }), "Jeu de démonstration chargé et analysé.")}>Charger</button>
                <button className="btn" disabled={busy} onClick={() => window.confirm("Retirer toutes les données de démonstration ?") && act(() => api("/demo", { method: "DELETE" }), "Données de démonstration retirées.")}>Retirer</button></div>
            </div>
          </section>
        )}
      </div>
    </>
  );
}
