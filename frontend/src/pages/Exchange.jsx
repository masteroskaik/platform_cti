import { useState } from "react";
import { api, download } from "../api";
import { useAuth } from "../auth";
import { ErrorNote } from "../ui";

export default function Exchange() {
  const { hasRole } = useAuth();
  const [minScore, setMinScore] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const base = (import.meta.env.VITE_API_URL || "http://localhost:8000").replace(/\/$/, "");

  async function importFile(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    setError(null); setResult(null);
    try {
      setResult(await api("/stix/import", { method: "POST", body: JSON.parse(await file.text()) }));
    } catch (e) { setError(e instanceof SyntaxError ? new Error("Ce fichier n'est pas du JSON valide.") : e); }
    event.target.value = "";
  }

  return (
    <>
      <div className="page-head"><div><h1>Échanges STIX / TAXII</h1><p>Partagez le renseignement avec d'autres outils au format standard STIX 2.1, ou consommez-le via TAXII 2.1.</p></div></div>
      <ErrorNote error={error} />
      <div className="grid-3">
        <section className="panel"><header><h2>Exporter (STIX 2.1)</h2></header>
          <div className="body stack">
            <p className="muted">Indicateurs actifs, malwares associés, techniques ATT&CK et vulnérabilités exploitées, avec leurs relations.</p>
            <label>Score minimal (facultatif)<input type="number" min="0" max="100" value={minScore} onChange={(e) => setMinScore(e.target.value)} /></label>
            <button className="btn primary" onClick={() => download("/stix/export", "cti-export.stix.json", { min_score: minScore || undefined }).catch(setError)}>Télécharger le bundle</button>
          </div></section>
        {hasRole("admin", "cti_analyst") && (
          <section className="panel"><header><h2>Importer un bundle STIX</h2></header>
            <div className="body stack">
              <p className="muted">Les indicateurs à comparaison simple sont importés avec une confiance modérée ; les relations restent « supposées » tant que vous ne les validez pas.</p>
              <input type="file" accept=".json,application/json,application/stix+json" onChange={importFile} aria-label="Fichier STIX" />
              {result && <div className="note info" role="status">{result.indicators} indicateur(s), {result.malwares} malware(s), {result.vulnerabilities} vulnérabilité(s), {result.relationships} relation(s) importés ; {result.ignored} objet(s) ignoré(s).</div>}
            </div></section>)}
        <section className="panel"><header><h2>Accès TAXII 2.1</h2></header>
          <div className="body stack">
            <p className="muted">Lecture seule, authentification par jeton « Bearer » (celui de votre session).</p>
            <ul className="list-plain mono"><li>{base}/taxii2/</li><li>{base}/taxii2/root/collections/</li><li>{base}/taxii2/root/collections/&lt;id&gt;/objects/</li></ul>
          </div></section>
      </div>
    </>
  );
}
