import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { BarList, CountUp, EmptyState, ErrorNote, formatNumber, Loading, ScoreChip, Sparkbars, StatusBadge, TACTIC_LABELS, timeAgo } from "../ui";

const SEV = { critical: "Critique", high: "Élevée", medium: "Moyenne", low: "Faible", none: "Non évaluée" };
const order = ["critical", "high", "medium", "low", "none"];

export default function Dashboard() {
  const { user, hasRole } = useAuth();
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => { api("/stats/overview").then(setD).catch(setError); }, []);

  if (error) return <ErrorNote error={error} />;
  if (!d) return <Loading />;
  const { counts } = d;
  const sorted = (rows) => [...rows].sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  const empty = counts.vulnerabilities === 0 && counts.iocs === 0;

  return (
    <>
      <div className="page-head"><div><h1>Bonjour {user.full_name.split(" ")[0]}</h1><p>Ce qui demande votre attention, classé par score de risque.</p></div></div>

      <div className="ledger">
        <div><div className="fig signal"><CountUp value={counts.open_alerts} /></div><div className="lbl">alertes ouvertes{d.mean_open_alert_score != null && ` · score moyen ${d.mean_open_alert_score}`}</div></div>
        <div><div className="fig"><CountUp value={counts.kev} /></div><div className="lbl">vulnérabilités activement exploitées sur {formatNumber(counts.vulnerabilities)}</div></div>
        <div><div className="fig"><CountUp value={counts.iocs} /></div><div className="lbl">indicateurs actifs</div></div>
        <div><div className="fig"><CountUp value={d.exposed_assets_at_risk} /></div><div className="lbl">actifs exposés avec une alerte ouverte</div></div>
      </div>

      {empty ? (
        <div className="panel"><EmptyState title="Aucune donnée pour le moment">
          {hasRole("admin", "cti_analyst") ? <>Lancez une collecte depuis <Link to="/sources">Sources et collectes</Link>{hasRole("admin") && <>, ou chargez le jeu de démonstration depuis <Link to="/assets">Actifs et journaux</Link></>}.</> : "Un analyste doit d'abord lancer la collecte."}
        </EmptyState></div>
      ) : (
        <>
          <div className="grid-3">
            <section className="panel"><header><h2>Alertes ouvertes par gravité</h2><Link to="/alerts">Voir</Link></header>
              <div className="body"><BarList empty="Aucune alerte ouverte." items={sorted(d.alerts_by_severity).map((a) => ({ label: SEV[a.severity], value: a.n, tone: a.severity }))} /></div></section>
            <section className="panel"><header><h2>Vulnérabilités par gravité</h2></header>
              <div className="body"><BarList items={sorted(d.vulns_by_severity).map((a) => ({ label: SEV[a.severity], value: a.n, tone: a.severity === "none" ? "" : a.severity }))} /></div></section>
            <section className="panel"><header><h2>Indicateurs par type</h2></header>
              <div className="body"><BarList items={d.iocs_by_type.map((t) => ({ label: t.type, value: t.n }))} /></div></section>
          </div>

          <div className="grid-3">
            <section className="panel"><header><h2>Vulnérabilités à traiter en premier</h2></header>
              <ul className="list-plain body">{d.top_vulnerabilities.length === 0 && <li className="muted">Scores non calculés : lancez l'analyse.</li>}
                {d.top_vulnerabilities.map((v) => <li key={v.cve_id} className="row between"><Link className="cve-id" to={`/vulnerabilities/${v.cve_id}`}>{v.cve_id}</Link><span className="row gap-sm">{v.is_kev && <span className="badge kev">Exploitée</span>}<ScoreChip score={v.score} /></span></li>)}</ul></section>
            <section className="panel"><header><h2>Indicateurs à surveiller</h2></header>
              <ul className="list-plain body">{d.top_iocs.length === 0 && <li className="muted">Scores non calculés : lancez l'analyse.</li>}
                {d.top_iocs.map((i) => <li key={i.id} className="row between gap-sm"><Link className="mono" style={{ wordBreak: "break-all" }} to={`/iocs/${i.id}`}>{i.value.length > 38 ? `${i.value.slice(0, 37)}…` : i.value}</Link><ScoreChip score={i.score} /></li>)}</ul></section>
            <section className="panel"><header><h2>Tactiques ATT&CK observées</h2><Link to="/mitre">Matrice</Link></header>
              <div className="body"><BarList empty="Aucune technique observée." items={d.tactics.map((t) => ({ label: TACTIC_LABELS[t.tactic] || t.tactic, value: t.n }))} /></div></section>
          </div>

          <div className="grid-2">
            <section className="panel"><header><h2>Indicateurs collectés (14 derniers jours)</h2></header><div className="body"><Sparkbars points={d.iocs_per_day} /></div></section>
            <section className="panel"><header><h2>Dernières collectes</h2></header>
              {d.last_jobs.length === 0 ? <EmptyState title="Aucune collecte lancée" /> : (
                <ul className="list-plain body">{d.last_jobs.map((j) => <li key={j.source} className="row between gap-sm"><span><strong>{j.source}</strong><span className="muted"> · {timeAgo(j.finished_at || j.created_at)}</span></span><StatusBadge status={j.status} /></li>)}</ul>)}
            </section>
          </div>
        </>
      )}
    </>
  );
}
