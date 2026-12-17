import { Play } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { EmptyState, ErrorNote, formatDateTime, formatNumber, Loading, StatusBadge, timeAgo } from "../ui";

const KIND_LABELS = {
  vulnerability: "Vulnérabilités",
  ioc: "Indicateurs de compromission",
  framework: "Référentiel",
  reputation: "Réputation",
  community: "Communauté",
};

function duration(job) {
  if (!job.started_at || !job.finished_at) return "—";
  const s = Math.round((new Date(job.finished_at) - new Date(job.started_at)) / 1000);
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
}

export default function Sources() {
  const { hasRole } = useAuth();
  const canCollect = hasRole("admin", "cti_analyst");
  const isAdmin = hasRole("admin");

  const [sources, setSources] = useState(null);
  const [jobs, setJobs] = useState([]);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(null);
  const timer = useRef(null);

  const load = useCallback(async () => {
    try {
      const [s, j] = await Promise.all([api("/sources"), api("/jobs", { params: { limit: 15 } })]);
      setSources(s);
      setJobs(j);
      return j;
    } catch (e) {
      setError(e);
      return [];
    }
  }, []);

  // Tant qu'une collecte est en cours, on actualise toutes les 3 secondes.
  useEffect(() => {
    let cancelled = false;
    async function tick() {
      const j = await load();
      if (cancelled) return;
      const running = j.some((x) => x.status === "pending" || x.status === "running");
      timer.current = setTimeout(tick, running ? 3000 : 30000);
    }
    tick();
    return () => {
      cancelled = true;
      clearTimeout(timer.current);
    };
  }, [load]);

  async function collect(name) {
    setBusy(name);
    setError(null);
    try {
      await api(`/sources/${name}/collect`, { method: "POST" });
      await load();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(null);
    }
  }

  async function toggle(source) {
    setError(null);
    try {
      await api(`/sources/${source.id}`, { method: "PATCH", body: { enabled: !source.enabled } });
      await load();
    } catch (e) {
      setError(e);
    }
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Sources et collectes</h1>
          <p>Les collectes planifiées tournent automatiquement. Vous pouvez aussi en lancer une à la main pour rafraîchir les données.</p>
        </div>
      </div>
      <ErrorNote error={error} />

      <section className="panel" style={{ marginBottom: 18 }}>
        <header><h2>Sources</h2></header>
        {!sources ? <Loading /> : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Source</th><th>Type</th><th>Fiabilité</th><th>Dernier succès</th><th>Quota du jour</th><th>Dernière erreur</th><th></th></tr>
              </thead>
              <tbody>
                {sources.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <strong>{s.name}</strong>
                      {!s.enabled && <div><span className="badge off">Désactivée</span></div>}
                    </td>
                    <td>{KIND_LABELS[s.kind] || s.kind}</td>
                    <td className="mono">{s.reliability}/100</td>
                    <td>{s.last_success_at ? timeAgo(s.last_success_at) : "jamais"}</td>
                    <td className="mono">{s.daily_quota ? `${s.requests_today}/${s.daily_quota}` : "—"}</td>
                    <td className="muted">{s.last_error ? <span title={s.last_error}>{s.last_error.slice(0, 60)}…</span> : "—"}</td>
                    <td>
                      <div className="row gap-sm">
                        {s.has_connector && s.key_missing ? (
                          <span className="muted">Clé d'API à configurer</span>
                        ) : s.has_connector && s.actions_only ? (
                          <span className="muted">Via GitHub Actions</span>
                        ) : s.has_connector ? (
                          canCollect && (
                            <button className="btn primary" disabled={!s.enabled || busy === s.name} onClick={() => collect(s.name)}>
                              <Play aria-hidden="true" /> Lancer la collecte
                            </button>
                          )
                        ) : (
                          <span className="muted">Connecteur à venir</span>
                        )}
                        {isAdmin && (
                          <button className="btn" onClick={() => toggle(s)}>{s.enabled ? "Désactiver" : "Activer"}</button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel">
        <header><h2>Historique des collectes</h2></header>
        {jobs.length === 0 ? (
          <EmptyState title="Aucune collecte pour le moment">Lancez-en une avec le bouton de la source souhaitée.</EmptyState>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>N°</th><th>Source</th><th>Statut</th><th>Déclenchement</th><th>Début</th><th>Durée</th><th>Nouvelles</th><th>Mises à jour</th><th>Erreur</th></tr>
              </thead>
              <tbody>
                {jobs.map((j) => (
                  <tr key={j.id}>
                    <td className="mono">#{j.id}</td>
                    <td>{j.source}</td>
                    <td><StatusBadge status={j.status} /></td>
                    <td>{j.trigger_type === "schedule" ? "Planifié" : "Manuel"}</td>
                    <td>{formatDateTime(j.started_at || j.created_at)}</td>
                    <td>{duration(j)}</td>
                    <td className="mono">{formatNumber(j.items_new)}</td>
                    <td className="mono">{formatNumber(j.items_updated)}</td>
                    <td className="muted">{j.error ? <span title={j.error}>{j.error.slice(0, 70)}</span> : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
