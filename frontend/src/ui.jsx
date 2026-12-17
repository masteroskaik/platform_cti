import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

const dateFmt = new Intl.DateTimeFormat("fr-FR", { dateStyle: "medium", timeStyle: "short" });
const dayFmt = new Intl.DateTimeFormat("fr-FR", { dateStyle: "medium" });

export const formatDateTime = (v) => (v ? dateFmt.format(new Date(v)) : "—");
export const formatDay = (v) => (v ? dayFmt.format(new Date(v)) : "—");
export const formatNumber = (v) => new Intl.NumberFormat("fr-FR").format(v ?? 0);

export function timeAgo(value) {
  if (!value) return "jamais";
  const seconds = Math.max(0, Math.round((Date.now() - new Date(value).getTime()) / 1000));
  if (seconds < 60) return "à l'instant";
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `il y a ${minutes} min`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `il y a ${hours} h`;
  return `il y a ${Math.round(hours / 24)} j`;
}

export function useDebounced(value, delay = 350) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(id);
  }, [value, delay]);
  return debounced;
}

export const SEVERITY_LABELS = { critical: "Critique", high: "Élevée", medium: "Moyenne", low: "Faible", none: "Aucune" };

export function severityFromScore(score) {
  if (score === null || score === undefined) return null;
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "none";
}

export function SeverityBadge({ severity }) {
  if (!severity) return <span className="muted">Non évaluée</span>;
  return <span className={`badge sev-${severity}`}>{SEVERITY_LABELS[severity] || severity}</span>;
}

export function KevBadge() {
  return (
    <span className="badge kev" title="Exploitation active confirmée (catalogue CISA KEV)">
      Exploitée
    </span>
  );
}

/** Jauge CVSS : 10 segments, un par point de score. */
export function CvssBar({ score, severity }) {
  if (score === null || score === undefined) return <span className="muted">—</span>;
  const value = Number(score);
  const level = severity || severityFromScore(value);
  return (
    <span className="cvss" role="img" aria-label={`CVSS ${value.toFixed(1)} sur 10`}>
      <span className="cvss-num">{value.toFixed(1)}</span>
      <span className={`cvss-bar sev-${level}`} aria-hidden="true">
        {Array.from({ length: 10 }, (_, i) => (
          <i key={i} className={i < Math.round(value) ? "on" : ""} />
        ))}
      </span>
    </span>
  );
}

const STATUS_LABELS = {
  pending: "En attente",
  running: "En cours",
  success: "Réussie",
  partial: "Partielle",
  failed: "Échec",
  quota_exceeded: "Quota atteint",
};

export function StatusBadge({ status }) {
  return <span className={`badge status-${status}`}>{STATUS_LABELS[status] || status}</span>;
}

export function Pagination({ total, limit, offset, onChange }) {
  if (!total) return null;
  const from = offset + 1;
  const to = Math.min(offset + limit, total);
  return (
    <div className="pagination">
      <span className="muted">
        {formatNumber(from)}–{formatNumber(to)} sur {formatNumber(total)}
      </span>
      <div className="row gap-sm">
        <button className="btn" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>
          Précédent
        </button>
        <button className="btn" disabled={to >= total} onClick={() => onChange(offset + limit)}>
          Suivant
        </button>
      </div>
    </div>
  );
}

export function ErrorNote({ error }) {
  if (!error) return null;
  return (
    <div className="note error" role="alert">
      {error.message || String(error)}
    </div>
  );
}

export function Loading({ label = "Chargement…" }) {
  return (
    <div role="status">
      <div className="loading">
        <span className="spinner" aria-hidden="true" />
        {label}
      </div>
      <div className="skeleton" aria-hidden="true"><i /><i /><i /></div>
    </div>
  );
}

/** Nombre qui monte jusqu'à sa valeur (respecte « mouvement réduit »). */
export function CountUp({ value, duration = 900 }) {
  const target = Number(value) || 0;
  const [shown, setShown] = useState(0);
  const raf = useRef(0);
  useEffect(() => {
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (reduce || target === 0) {
      setShown(target);
      return undefined;
    }
    const start = performance.now();
    const tick = (now) => {
      const t = Math.min(1, (now - start) / duration);
      setShown(Math.round(target * (1 - (1 - t) ** 3)));
      if (t < 1) raf.current = requestAnimationFrame(tick);
    };
    raf.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf.current);
  }, [target, duration]);
  return <>{formatNumber(shown)}</>;
}

export function EmptyState({ title, children }) {
  return (
    <div className="empty">
      <strong>{title}</strong>
      {children && <p>{children}</p>}
    </div>
  );
}

/** Ouvre uniquement les liens http(s) : on n'affiche jamais un lien javascript: venant d'une source externe. */
export function SafeLink({ href, children }) {
  if (!/^https?:\/\//i.test(href || "")) return <span>{children}</span>;
  return (
    <a href={href} target="_blank" rel="noopener noreferrer">
      {children}
    </a>
  );
}

// ---------- Scores, relations, graphiques simples ----------
export function bucketOf(score) {
  return score >= 80 ? "critical" : score >= 60 ? "high" : score >= 40 ? "medium" : "low";
}

export function ScoreChip({ score }) {
  if (score === null || score === undefined) return <span className="muted">—</span>;
  const n = Number(score);
  return <span className={`score-chip sev-${bucketOf(n)}`}>{n.toFixed(0)}</span>;
}

/** Explique le score : un critère par ligne, avec sa pondération, sa valeur et sa justification. */
export function ScorePanel({ detail }) {
  if (!detail) return <section className="panel"><header><h2>Score de risque</h2></header><div className="body muted">Pas encore calculé. Lancez l'analyse depuis « Actifs et journaux ».</div></section>;
  const total = Number(detail.score);
  return (
    <section className="panel">
      <header>
        <h2>Score de risque</h2>
        <span className="row gap-sm"><ScoreChip score={total} /><SeverityBadge severity={bucketOf(total)} /></span>
      </header>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Critère</th><th>Poids</th><th>Valeur</th><th>Points</th><th>Pourquoi</th></tr></thead>
          <tbody>
            {detail.factors.map((f) => (
              <tr key={f.key}>
                <td><strong>{f.label}</strong></td>
                <td className="mono">{f.weight}</td>
                <td><span className="meter" aria-label={`${Math.round(f.value * 100)} %`}><i style={{ width: `${f.value * 100}%` }} /></span></td>
                <td className="mono">{f.points}</td>
                <td className="muted">{f.detail}</td>
              </tr>
            ))}
          </tbody>
          <tfoot><tr><td colSpan={3}><strong>Total</strong></td><td className="mono"><strong>{total.toFixed(1)}</strong></td><td className="muted">Somme des points, sur 100 (algorithme {detail.algorithm_version}).</td></tr></tfoot>
        </table>
      </div>
    </section>
  );
}

export function entityPath(e) {
  switch (e.type) {
    case "ioc": return `/iocs/${e.id}`;
    case "vulnerability": return `/vulnerabilities/${e.label}`;
    case "technique": return `/mitre?t=${e.sub}`;
    default: return `/graph?type=${e.type}&id=${e.id}`;
  }
}
export const TYPE_LABELS = { ioc: "Indicateur", vulnerability: "Vulnérabilité", malware: "Malware", threat_actor: "Groupe", campaign: "Campagne", technique: "Technique", asset: "Actif", event: "Événement" };

export function RelationList({ relations, limit = 30 }) {
  if (!relations?.length) return <p className="muted">Aucune relation connue.</p>;
  return (
    <ul className="rels">
      {relations.slice(0, limit).map((r, i) => (
        <li key={i}>
          <div className="row gap-sm wrap">
            <span className={`badge ${r.status === "confirmed" ? "status-success" : "status-partial"}`}>{r.status === "confirmed" ? "Confirmée" : "Supposée"}</span>
            <span className="muted">{r.direction === "out" ? "→" : "←"} {r.relation_type}</span>
            <span className="muted">{TYPE_LABELS[r.other.type] || r.other.type}</span>
            <Link to={entityPath(r.other)}>{r.other.label}</Link>
            <span className="mono muted">confiance {r.confidence}</span>
          </div>
          <div className="why">{r.justification}</div>
        </li>
      ))}
    </ul>
  );
}

export function BarList({ items, empty = "Aucune donnée." }) {
  const max = Math.max(1, ...items.map((i) => Number(i.value)));
  if (!items.length) return <p className="muted">{empty}</p>;
  return (
    <ul className="bars">
      {items.map((i) => (
        <li key={i.label}>
          <span className="bar-label">{i.label}</span>
          <span className="bar-track"><i className={i.tone ? `sev-${i.tone}` : ""} style={{ width: `${(Number(i.value) / max) * 100}%` }} /></span>
          <span className="mono">{formatNumber(i.value)}</span>
        </li>
      ))}
    </ul>
  );
}

export function Sparkbars({ points }) {
  const max = Math.max(1, ...points.map((p) => Number(p.n)));
  return (
    <div className="spark" role="img" aria-label="Indicateurs collectés par jour sur 14 jours">
      {points.map((p) => <i key={p.day} title={`${formatDay(p.day)} : ${p.n}`} style={{ height: `${Math.max(4, (Number(p.n) / max) * 100)}%` }} />)}
    </div>
  );
}

export const ACTION_LABELS = { patch: "Corriger", block: "Bloquer", investigate: "Investiguer", isolate: "Isoler" };
export const TACTIC_LABELS = {
  reconnaissance: "Reconnaissance", "resource-development": "Développement de ressources", "initial-access": "Accès initial", execution: "Exécution",
  persistence: "Persistance", "privilege-escalation": "Élévation de privilèges", "defense-evasion": "Évasion des défenses", "credential-access": "Accès aux identifiants",
  discovery: "Découverte", "lateral-movement": "Mouvement latéral", collection: "Collecte", "command-and-control": "Commande et contrôle", exfiltration: "Exfiltration", impact: "Impact",
};
