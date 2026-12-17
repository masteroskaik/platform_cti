import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, download } from "../api";
import { ErrorNote } from "../ui";

const SUGGESTIONS = ["Que sait-on de CVE-2021-44228 ?", "Quelles alertes critiques sont ouvertes ?", "Que signifie la technique T1110 ?"];

function sourceLink(ref) {
  if (ref.startsWith("CVE-")) return `/vulnerabilities/${ref}`;
  if (ref.startsWith("ALERT-")) return `/alerts/${ref.slice(6)}`;
  if (ref.startsWith("IOC:")) return `/iocs?q=${encodeURIComponent(ref.slice(4))}`;
  return `/mitre?t=${ref}`;
}

export default function Assistant() {
  const [log, setLog] = useState([]);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const endRef = useRef(null);

  async function ask(question) {
    if (!question.trim() || busy) return;
    setBusy(true); setError(null); setText("");
    setLog((l) => [...l, { q: question }]);
    try {
      const a = await api("/assistant/ask", { method: "POST", body: { question } });
      setLog((l) => [...l.slice(0, -1), { q: question, a }]);
    } catch (e) {
      setLog((l) => l.slice(0, -1)); setError(e);
    } finally {
      setBusy(false);
      setTimeout(() => endRef.current?.scrollIntoView({ behavior: "smooth" }), 50);
    }
  }
  async function report(item) {
    try {
      const r = await api("/reports", { method: "POST", body: { kind: "assistant", question: item.q, answer: item.a.answer, sources: item.a.sources.map((s) => s.ref) } });
      await download(`/reports/${r.id}/download`, `assistant-${r.id}.pdf`, { format: "pdf" });
    } catch (e) { setError(e); }
  }

  return (
    <>
      <div className="page-head"><div><h1>Assistant d'analyse</h1><p>Il répond uniquement à partir de la base de la plateforme et cite ses sources. S'il ne trouve rien, il le dit.</p></div></div>
      <ErrorNote error={error} />
      <div className="chat">
        {log.length === 0 && <div className="chips">{SUGGESTIONS.map((s) => <button key={s} className="chip" onClick={() => ask(s)}>{s}</button>)}</div>}
        {log.map((m, i) => (
          <div key={i} className="chat">
            <div className="msg-q">{m.q}</div>
            {m.a ? (
              <div className="panel msg-a"><div className="body stack">
                <div className="answer">{m.a.answer}</div>
                {m.a.warnings.map((w) => <div key={w} className="note">{w}</div>)}
                <div className="row between wrap gap-sm">
                  <div className="chips">{m.a.sources.length === 0 ? <span className="muted">Aucune source citée</span> : m.a.sources.map((s) => <Link key={s.ref} className="chip mono" to={sourceLink(s.ref)}>{s.ref}</Link>)}</div>
                  <div className="row gap-sm"><span className="muted">Recherche : {m.a.retrieval}</span>{!m.a.refused && <button className="btn" onClick={() => report(m)}>Rapport PDF</button>}</div>
                </div>
              </div></div>
            ) : <div className="muted">Analyse en cours…</div>}
          </div>
        ))}
        <div ref={endRef} />
      </div>
      <form className="ask-bar" onSubmit={(e) => { e.preventDefault(); ask(text); }}>
        <input type="text" value={text} maxLength={500} onChange={(e) => setText(e.target.value)} placeholder="Posez une question sur une CVE, un indicateur, une technique ou une alerte" aria-label="Votre question" />
        <button className="btn primary" disabled={busy}>{busy ? "Analyse…" : "Demander"}</button>
      </form>
      <p className="muted">Les réponses sont générées par un modèle de langage : vérifiez les sources citées avant toute décision.</p>
    </>
  );
}
