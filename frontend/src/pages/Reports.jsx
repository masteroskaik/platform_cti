import { useEffect, useState } from "react";
import { api, download } from "../api";
import { EmptyState, ErrorNote, formatDateTime, Loading } from "../ui";

export default function Reports() {
  const [items, setItems] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const load = () => api("/reports").then(setItems).catch(setError);
  useEffect(() => { load(); }, []);

  async function create() {
    setBusy(true); setError(null);
    try { await api("/reports", { method: "POST", body: { kind: "synthese" } }); await load(); } catch (e) { setError(e); } finally { setBusy(false); }
  }
  const get = (id, format) => download(`/reports/${id}/download`, `rapport-${id}.${format}`, { format }).catch(setError);

  return (
    <>
      <div className="page-head">
        <div><h1>Rapports</h1><p>Chaque rapport liste ses sources et la date de leur dernière collecte, pour que chaque information soit traçable.</p></div>
        <button className="btn primary" disabled={busy} onClick={create}>Nouvelle synthèse</button>
      </div>
      <ErrorNote error={error} />
      <section className="panel">
        {!items ? <Loading /> : items.length === 0 ? <EmptyState title="Aucun rapport">Générez une synthèse, ou un rapport depuis une alerte ou une réponse de l'assistant.</EmptyState> : (
          <div className="table-wrap"><table>
            <thead><tr><th>Titre</th><th>Type</th><th>Auteur</th><th>Créé</th><th>Télécharger</th></tr></thead>
            <tbody>{items.map((r) => (
              <tr key={r.id}><td><strong>{r.title}</strong></td><td>{r.report_type}</td><td>{r.author || "—"}</td><td>{formatDateTime(r.created_at)}</td>
                <td><div className="row gap-sm"><button className="btn" onClick={() => get(r.id, "pdf")}>PDF</button><button className="btn" onClick={() => get(r.id, "docx")}>Word</button></div></td></tr>))}</tbody>
          </table></div>)}
      </section>
    </>
  );
}
