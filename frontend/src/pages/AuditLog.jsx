import { useEffect, useState } from "react";
import { api } from "../api";
import { EmptyState, ErrorNote, formatDateTime, Loading, Pagination } from "../ui";

const PAGE = 50;
const ACTIONS = {
  login_success: "Connexion réussie",
  login_failed: "Connexion échouée",
  login_blocked: "Connexion bloquée (trop d'essais)",
  access_denied: "Accès refusé",
  user_created: "Utilisateur créé",
  user_updated: "Utilisateur modifié",
  source_updated: "Source modifiée",
  collection_triggered: "Collecte lancée",
};

export default function AuditLog() {
  const [action, setAction] = useState("");
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    let active = true;
    setError(null);
    api("/audit-logs", { params: { action, limit: PAGE, offset } })
      .then((d) => active && setData(d))
      .catch((e) => active && setError(e));
    return () => { active = false; };
  }, [action, offset]);

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Journal d'audit</h1>
          <p>Qui a fait quoi, quand et depuis quelle adresse. Les entrées ne sont jamais modifiables depuis l'application.</p>
        </div>
      </div>
      <section className="panel">
        <div className="filters">
          <label>
            Action
            <select value={action} onChange={(e) => { setAction(e.target.value); setOffset(0); }}>
              <option value="">Toutes</option>
              {Object.entries(ACTIONS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </label>
        </div>
        <ErrorNote error={error} />
        {!data && !error && <Loading />}
        {data && data.items.length === 0 && <EmptyState title="Aucune entrée" />}
        {data && data.items.length > 0 && (
          <>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Date</th><th>Action</th><th>Utilisateur</th><th>Ressource</th><th>Adresse IP</th><th>Détails</th></tr></thead>
                <tbody>
                  {data.items.map((l) => (
                    <tr key={l.id}>
                      <td>{formatDateTime(l.created_at)}</td>
                      <td>{ACTIONS[l.action] || l.action}<div className="mono muted">{l.action}</div></td>
                      <td>{l.user_email || "—"}</td>
                      <td>{l.resource_type ? `${l.resource_type} ${l.resource_id ?? ""}` : "—"}</td>
                      <td className="mono">{l.ip_address || "—"}</td>
                      <td className="mono muted">{Object.keys(l.details || {}).length ? JSON.stringify(l.details) : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination total={data.total} limit={PAGE} offset={offset} onChange={setOffset} />
          </>
        )}
      </section>
    </>
  );
}
