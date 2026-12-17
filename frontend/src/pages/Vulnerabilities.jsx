import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { CvssBar, EmptyState, ErrorNote, formatDay, KevBadge, Loading, Pagination, ScoreChip, SeverityBadge, useDebounced } from "../ui";

const PAGE = 25;

export default function Vulnerabilities() {
  const [params, setParams] = useSearchParams();
  const q = params.get("q") || "";
  const severity = params.get("severity") || "";
  const kev = params.get("kev") === "true";
  const sort = params.get("sort") || "published_desc";
  const offset = Number(params.get("offset") || 0);

  const [search, setSearch] = useState(q);
  const debounced = useDebounced(search);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  function update(changes) {
    const next = new URLSearchParams(params);
    Object.entries({ offset: 0, ...changes }).forEach(([key, value]) => {
      if (value === "" || value === false || value === 0 || value === null) next.delete(key);
      else next.set(key, String(value));
    });
    setParams(next, { replace: true });
  }

  useEffect(() => {
    if (debounced !== q) update({ q: debounced });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [debounced]);

  useEffect(() => {
    let active = true;
    setError(null);
    api("/vulnerabilities", { params: { q, severity, kev: kev || undefined, sort, limit: PAGE, offset } })
      .then((d) => active && setData(d))
      .catch((e) => active && setError(e));
    return () => {
      active = false;
    };
  }, [q, severity, kev, sort, offset]);

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Vulnérabilités</h1>
          <p>Recherchez par identifiant CVE, éditeur, produit ou mot de la description.</p>
        </div>
      </div>

      <section className="panel">
        <div className="filters">
          <label className="grow">
            Recherche
            <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="CVE-2026-1234, apache, injection…" />
          </label>
          <label>
            Gravité
            <select value={severity} onChange={(e) => update({ severity: e.target.value })}>
              <option value="">Toutes</option>
              <option value="critical">Critique</option>
              <option value="high">Élevée</option>
              <option value="medium">Moyenne</option>
              <option value="low">Faible</option>
            </select>
          </label>
          <label>
            Trier par
            <select value={sort} onChange={(e) => update({ sort: e.target.value })}>
              <option value="score_desc">Score de risque décroissant</option>
              <option value="published_desc">Publication la plus récente</option>
              <option value="modified_desc">Dernière modification</option>
              <option value="cvss_desc">Score CVSS décroissant</option>
              <option value="kev_added_desc">Ajout récent au catalogue KEV</option>
            </select>
          </label>
          <label className="check">
            <input type="checkbox" checked={kev} onChange={(e) => update({ kev: e.target.checked })} />
            Exploitées activement uniquement
          </label>
        </div>

        <ErrorNote error={error} />
        {!data && !error && <Loading />}
        {data && data.items.length === 0 && (
          <EmptyState title="Aucune vulnérabilité ne correspond">Modifiez ou retirez un filtre. Si la base est vide, lancez une collecte depuis « Sources et collectes ».</EmptyState>
        )}
        {data && data.items.length > 0 && (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>Risque</th>
                    <th>CVSS</th>
                    <th>Gravité</th>
                    <th>Produit</th>
                    <th>Description</th>
                    <th>Publiée</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((v) => (
                    <tr key={v.cve_id} className={`rail ${v.severity ? `sev-${v.severity}` : ""}`}>
                      <td>
                        <Link className="cve-id" to={`/vulnerabilities/${v.cve_id}`}>{v.cve_id}</Link>
                        {v.is_kev && (
                          <div>
                            <KevBadge />
                          </div>
                        )}
                      </td>
                      <td><ScoreChip score={v.score} /></td>
                      <td><CvssBar score={v.cvss_score} severity={v.severity} /></td>
                      <td><SeverityBadge severity={v.severity} /></td>
                      <td>{[v.vendor, v.product].filter(Boolean).join(" ") || "—"}</td>
                      <td><span className="cell-desc">{v.description || "—"}</span></td>
                      <td>{formatDay(v.published_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination total={data.total} limit={PAGE} offset={offset} onChange={(o) => update({ offset: o })} />
          </>
        )}
      </section>
    </>
  );
}
