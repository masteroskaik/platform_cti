import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import { EmptyState, ErrorNote, Loading, RelationList } from "../ui";

export default function Mitre() {
  const [params, setParams] = useSearchParams();
  const selected = params.get("t");
  const [matrix, setMatrix] = useState(null);
  const [tech, setTech] = useState(null);
  const [onlyHits, setOnlyHits] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => { api("/mitre/matrix").then(setMatrix).catch(setError); }, []);
  useEffect(() => {
    if (!selected) return setTech(null);
    api(`/mitre/techniques/${selected}`).then(setTech).catch(setError);
  }, [selected]);

  if (error && !matrix) return <ErrorNote error={error} />;
  if (!matrix) return <Loading />;
  if (!matrix.version) return <div className="panel"><EmptyState title="Référentiel ATT&CK absent">Importez-le avec le workflow GitHub « Collecte CTI » (source mitre_attack), ou chargez le jeu de démonstration pour un aperçu réduit.</EmptyState></div>;

  return (
    <>
      <div className="page-head">
        <div><h1>Matrice MITRE ATT&CK</h1><p>Version {matrix.version}. En orange : techniques mises en évidence par vos données (observées) ; en bleu : techniques utilisées par des malwares ou groupes connus.</p></div>
        <label className="check"><input type="checkbox" checked={onlyHits} onChange={(e) => setOnlyHits(e.target.checked)} />Techniques concernées uniquement</label>
      </div>
      <ErrorNote error={error} />
      <div className="matrix">
        {matrix.tactics.map((tac) => {
          const list = tac.techniques.filter((t) => !onlyHits || t.observed > 0 || t.referenced > 0);
          if (!list.length) return null;
          return (
            <div key={tac.id}>
              <h3>{tac.label} <span className="muted">({list.length})</span></h3>
              {list.map((t) => (
                <button key={t.technique_id} className={`tech ${t.observed > 0 ? "obs" : t.referenced > 0 ? "ref" : ""} ${selected === t.technique_id ? "sel" : ""}`} onClick={() => setParams({ t: t.technique_id })}>
                  {t.name}<span className="mono">{t.technique_id}{t.observed > 0 && ` · ${t.observed} observée(s)`}</span>
                </button>))}
            </div>);
        })}
      </div>
      {tech && (
        <section className="panel" style={{ marginTop: 18 }}>
          <header><h2><span className="mono">{tech.technique_id}</span> {tech.name}</h2><span className="muted">{tech.tactics.join(", ")}</span></header>
          <div className="body stack">
            <p style={{ maxWidth: "80ch" }}>{tech.description}</p>
            {tech.subtechniques.length > 0 && <div><strong>Sous-techniques</strong><div className="chips" style={{ marginTop: 6 }}>{tech.subtechniques.map((s) => <button key={s.technique_id} className="chip" onClick={() => setParams({ t: s.technique_id })}><span className="mono">{s.technique_id}</span> {s.name}</button>)}</div></div>}
            <div><strong>Entités reliées</strong><RelationList relations={tech.relations} /></div>
          </div>
        </section>
      )}
    </>
  );
}
