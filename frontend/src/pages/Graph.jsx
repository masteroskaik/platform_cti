import { Maximize2, RefreshCw, ZoomIn, ZoomOut } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { EmptyState, ErrorNote, Loading, ScoreChip, TYPE_LABELS, entityPath, useDebounced } from "../ui";

const W = 820, H = 620;
const COLORS = { ioc: "var(--brand-2)", vulnerability: "var(--sev-high)", malware: "var(--signal)", threat_actor: "#9d6bdc", technique: "#5b86c7", asset: "var(--ok)", event: "var(--ink-3)", campaign: "#d0589a" };
const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
const reducedMotion = () => window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

/** Un nœud est d'autant plus gros que son score de risque est élevé ; le centre est le plus gros. */
const nodeRadius = (node, isCenter) => (isCenter ? 24 : 12 + Math.min(8, Math.round((Number(node.score) || 0) / 12.5)));

/** Un pas de simulation : répulsion entre nœuds, ressorts le long des liens, légère gravité vers le centre. */
function advance(S) {
  const { nodes, links } = S;
  const k = Math.max(S.alpha, 0.3);
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      const p = nodes[i], q = nodes[j];
      let dx = q.x - p.x, dy = q.y - p.y;
      let d2 = dx * dx + dy * dy;
      if (d2 < 1) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d2 = 1; }
      const d = Math.sqrt(d2);
      const minGap = p.r + q.r + 16;
      const f = (24000 * k) / d2 + (d < minGap ? (minGap - d) * 0.5 : 0);
      const fx = (dx / d) * f, fy = (dy / d) * f;
      p.vx -= fx; p.vy -= fy; q.vx += fx; q.vy += fy;
    }
  }
  for (const { s, t } of links) {
    const dx = t.x - s.x, dy = t.y - s.y;
    const d = Math.hypot(dx, dy) || 1;
    const f = (d - (105 + s.r + t.r)) * 0.045 * k;
    const fx = (dx / d) * f, fy = (dy / d) * f;
    s.vx += fx; s.vy += fy; t.vx -= fx; t.vy -= fy;
  }
  for (const n of nodes) {
    n.vx += (W / 2 - n.x) * 0.012 * k;
    n.vy += (H / 2 - n.y) * 0.012 * k;
    if (n.pinned) { n.vx = 0; n.vy = 0; continue; }
    n.vx *= 0.62; n.vy *= 0.62;
    n.x += n.vx; n.y += n.vy;
  }
  S.alpha *= 0.972;
}

/** Cadrage qui englobe tous les nœuds (marge pour les libellés). */
function fitTarget(S) {
  let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
  for (const n of S.nodes) {
    x0 = Math.min(x0, n.x - n.r - 30); x1 = Math.max(x1, n.x + n.r + 30);
    y0 = Math.min(y0, n.y - n.r - 30); y1 = Math.max(y1, n.y + n.r + 44);
  }
  const k = clamp(Math.min(W / Math.max(x1 - x0, 120), H / Math.max(y1 - y0, 120)), 0.5, 1.3);
  return { k, x: W / 2 - ((x0 + x1) / 2) * k, y: H / 2 - ((y0 + y1) / 2) * k };
}

function GraphCanvas({ graph, selected, onSelect }) {
  const svgRef = useRef(null);
  const sim = useRef(null);
  const drag = useRef(null);
  const [, setTick] = useState(0);
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const [hover, setHover] = useState(null);
  const [panning, setPanning] = useState(false);
  const [ready, setReady] = useState(false);

  // (Re)construit la simulation quand le graphe change.
  useEffect(() => {
    const count = graph.nodes.length;
    const nodes = graph.nodes.map((node, i) => {
      const center = node.id === graph.center;
      const angle = (2 * Math.PI * i) / Math.max(1, count);
      const radius = center ? 0 : 130 + (i % 4) * 28;
      return { id: node.id, x: W / 2 + radius * Math.cos(angle), y: H / 2 + radius * Math.sin(angle), vx: 0, vy: 0, r: nodeRadius(node, center), center, pinned: false };
    });
    const idx = Object.fromEntries(nodes.map((n) => [n.id, n]));
    const links = graph.edges.filter((e) => idx[e.from] && idx[e.to]).map((e) => ({ s: idx[e.from], t: idx[e.to] }));
    const S = { nodes, idx, links, alpha: 1, userMoved: false, settle: 40 };
    sim.current = S;
    setView({ x: 0, y: 0, k: 1 });
    setReady(true);

    let raf = 0;
    const loop = () => {
      raf = 0;
      advance(S);
      // Tant que l'utilisateur n'a pas touché à la vue, le cadrage suit le graphe en douceur.
      if (!S.userMoved) {
        const t = fitTarget(S);
        setView((v) => ({ k: v.k + (t.k - v.k) * 0.12, x: v.x + (t.x - v.x) * 0.12, y: v.y + (t.y - v.y) * 0.12 }));
        S.settle -= 1;
      }
      setTick((t) => (t + 1) % 1e9);
      if (S.alpha > 0.02 || drag.current?.type === "node" || (!S.userMoved && S.settle > 0)) raf = requestAnimationFrame(loop);
    };
    S.wake = (alpha = 0.35) => {
      S.alpha = Math.max(S.alpha, alpha);
      if (!S.userMoved) S.settle = 40;
      if (!raf) raf = requestAnimationFrame(loop);
    };
    if (reducedMotion()) {
      for (let i = 0; i < 300; i++) advance(S);
      S.alpha = 0;
      setView(fitTarget(S));
      setTick((t) => t + 1);
    } else {
      raf = requestAnimationFrame(loop);
    }
    return () => { if (raf) cancelAnimationFrame(raf); };
  }, [graph]);

  // Zoom à la molette, centré sur le curseur (écouteur non passif pour bloquer le défilement de la page).
  useEffect(() => {
    const el = svgRef.current;
    if (!el) return undefined;
    const onWheel = (e) => {
      e.preventDefault();
      if (sim.current) sim.current.userMoved = true;
      const r = el.getBoundingClientRect();
      const px = (e.clientX - r.left) * (W / r.width), py = (e.clientY - r.top) * (H / r.height);
      setView((v) => {
        const k = clamp(v.k * Math.exp(-e.deltaY * 0.0015), 0.35, 3.5);
        return { k, x: px - ((px - v.x) / v.k) * k, y: py - ((py - v.y) / v.k) * k };
      });
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [ready]); // le SVG n'existe qu'après la première simulation

  const zoomBy = (factor) => {
    sim.current.userMoved = true;
    setView((v) => {
      const k = clamp(v.k * factor, 0.35, 3.5);
      return { k, x: W / 2 - ((W / 2 - v.x) / v.k) * k, y: H / 2 - ((H / 2 - v.y) / v.k) * k };
    });
  };

  const scaleOf = () => W / svgRef.current.getBoundingClientRect().width;
  const toWorld = (cx, cy) => {
    const r = svgRef.current.getBoundingClientRect();
    return { x: ((cx - r.left) * (W / r.width) - view.x) / view.k, y: ((cy - r.top) * (H / r.height) - view.y) / view.k };
  };

  function onBackgroundDown(e) {
    drag.current = { type: "pan", sx: e.clientX, sy: e.clientY, ox: view.x, oy: view.y, moved: false };
    svgRef.current.setPointerCapture(e.pointerId);
    setPanning(true);
  }
  function onNodeDown(e, id) {
    e.stopPropagation();
    drag.current = { type: "node", id, sx: e.clientX, sy: e.clientY, moved: false };
    svgRef.current.setPointerCapture(e.pointerId);
  }
  function onMove(e) {
    const d = drag.current;
    if (!d) return;
    if (Math.hypot(e.clientX - d.sx, e.clientY - d.sy) > 4) d.moved = true;
    if (!d.moved) return;
    sim.current.userMoved = true;
    if (d.type === "pan") {
      const s = scaleOf();
      setView((v) => ({ ...v, x: d.ox + (e.clientX - d.sx) * s, y: d.oy + (e.clientY - d.sy) * s }));
    } else {
      const n = sim.current.idx[d.id];
      const p = toWorld(e.clientX, e.clientY);
      n.x = p.x; n.y = p.y; n.pinned = true;
      sim.current.wake(0.4);
    }
  }
  function onUp(e) {
    const d = drag.current;
    drag.current = null;
    setPanning(false);
    if (svgRef.current?.hasPointerCapture(e.pointerId)) svgRef.current.releasePointerCapture(e.pointerId);
    if (!d) return;
    if (d.type === "node") {
      if (!d.moved) { sim.current.idx[d.id].pinned = false; onSelect(d.id); }
    } else if (!d.moved) {
      onSelect(null);
    }
  }

  const focusId = hover ?? selected;
  const adjacency = useMemo(() => {
    const m = {};
    graph.edges.forEach((e) => { (m[e.from] ||= new Set()).add(e.to); (m[e.to] ||= new Set()).add(e.from); });
    return m;
  }, [graph]);
  const active = focusId ? new Set([focusId, ...(adjacency[focusId] || [])]) : null;
  const S = sim.current;
  if (!S) return null;
  const many = graph.nodes.length > 14;

  return (
    <div className="graph-stage">
      <svg ref={svgRef} className={`graph-svg${panning ? " panning" : ""}`} viewBox={`0 0 ${W} ${H}`} role="group" aria-label="Graphe des relations : glisser pour déplacer, molette pour zoomer"
        onPointerDown={onBackgroundDown} onPointerMove={onMove} onPointerUp={onUp} onPointerCancel={onUp}>
        <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
          {graph.edges.map((e) => {
            const a = S.idx[e.from], b = S.idx[e.to];
            if (!a || !b) return null;
            const hot = focusId && (e.from === focusId || e.to === focusId);
            return (
              <g key={e.id}>
                <line className={`g-edge ${e.status}${hot ? " hot" : ""}${focusId && !hot ? " dim" : ""}`} x1={a.x} y1={a.y} x2={b.x} y2={b.y}>
                  <title>{`${e.relation_type} (${e.status === "confirmed" ? "confirmée" : "supposée"}) : ${e.justification}`}</title>
                </line>
                {hot && <text className="g-edge-label" x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 6}>{e.relation_type}</text>}
              </g>
            );
          })}
          {graph.nodes.map((n, i) => {
            const p = S.idx[n.id];
            if (!p) return null;
            const isSelected = selected === n.id;
            const showLabel = p.center || isSelected || active?.has(n.id) || !many || view.k > 1.4;
            const label = n.label.length > 24 ? `${n.label.slice(0, 23)}…` : n.label;
            return (
              <g key={n.id} className={`g-node t-${n.type}${p.center ? " center" : ""}${isSelected ? " selected" : ""}${active && !active.has(n.id) ? " dim" : ""}`}
                transform={`translate(${p.x},${p.y})`} tabIndex={0} role="button" aria-label={`${TYPE_LABELS[n.type] || n.type} ${n.label}`}
                onPointerDown={(e) => onNodeDown(e, n.id)} onPointerEnter={() => !drag.current && setHover(n.id)} onPointerLeave={() => setHover(null)}
                onFocus={() => setHover(n.id)} onBlur={() => setHover(null)} onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), onSelect(n.id))}>
                <circle className="halo" r={p.r + 11} />
                <circle className="core" r={p.r} style={{ animationDelay: `${Math.min(i, 24) * 35}ms` }} />
                {showLabel && <text y={p.r + 15}>{label}</text>}
                {showLabel && (p.center || isSelected || hover === n.id) && <text className="sub" y={p.r + 28}>{TYPE_LABELS[n.type] || n.type}</text>}
              </g>
            );
          })}
        </g>
      </svg>
      <div className="g-ctrl">
        <button className="btn" onClick={() => zoomBy(1.3)} aria-label="Zoomer" title="Zoomer"><ZoomIn aria-hidden="true" /></button>
        <button className="btn" onClick={() => zoomBy(1 / 1.3)} aria-label="Dézoomer" title="Dézoomer"><ZoomOut aria-hidden="true" /></button>
        <button className="btn" onClick={() => { S.userMoved = false; S.wake(0.05); }} aria-label="Recentrer la vue" title="Recentrer la vue"><Maximize2 aria-hidden="true" /></button>
        <button className="btn" onClick={() => { S.nodes.forEach((n) => { n.pinned = false; }); S.wake(1); }} aria-label="Réorganiser le graphe" title="Réorganiser"><RefreshCw aria-hidden="true" /></button>
      </div>
      <div className="g-hint">Molette : zoom · Glisser : déplacer · Survol : voisins</div>
    </div>
  );
}

export default function Graph() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const type = params.get("type"), id = params.get("id");
  const depth = Number(params.get("depth") || 1);
  const [graph, setGraph] = useState(null);
  const [selected, setSelected] = useState(null);
  const [error, setError] = useState(null);
  const [term, setTerm] = useState("");
  const q = useDebounced(term);
  const [found, setFound] = useState([]);

  useEffect(() => {
    if (q.trim().length < 2) return setFound([]);
    api("/graph/search", { params: { q } }).then(setFound).catch(() => setFound([]));
  }, [q]);

  useEffect(() => {
    if (!type || !id) return;
    setGraph(null); setSelected(null); setError(null);
    api("/graph", { params: { type, id, depth } }).then(setGraph).catch(setError);
  }, [type, id, depth]);

  const node = graph?.nodes.find((n) => n.id === selected);
  const edgesOfNode = graph && selected ? graph.edges.filter((e) => e.from === selected || e.to === selected) : [];
  const byId = Object.fromEntries((graph?.nodes || []).map((n) => [n.id, n]));

  return (
    <>
      <div className="page-head"><div><h1>Graphe de menaces</h1><p>Les liens pleins sont confirmés, les pointillés sont supposés. Cliquez sur un nœud pour lire la justification de chaque lien.</p></div></div>
      <section className="panel" style={{ marginBottom: 18 }}>
        <div className="filters">
          <label className="grow">Chercher une entité (CVE, indicateur, malware, actif, technique)<input type="search" value={term} onChange={(e) => setTerm(e.target.value)} placeholder="CVE-2021-44228, 203.0.113.99, Emotet…" /></label>
          <label>Profondeur<select value={depth} onChange={(e) => setParams({ type, id, depth: e.target.value })} disabled={!type}><option value="1">1 niveau</option><option value="2">2 niveaux</option></select></label>
        </div>
        {found.length > 0 && <div className="body chips">{found.map((f) => <button key={`${f.type}${f.id}`} className="chip" onClick={() => { setTerm(""); setParams({ type: f.type, id: f.id, depth: 1 }); }}><strong>{TYPE_LABELS[f.type]}</strong> {f.label}</button>)}</div>}
      </section>
      <ErrorNote error={error} />
      {!type && <div className="panel"><EmptyState title="Choisissez une entité de départ">Recherchez ci-dessus, ou ouvrez le graphe depuis une alerte, un indicateur ou une vulnérabilité.</EmptyState></div>}
      {type && !graph && !error && <Loading />}
      {graph && (
        <div className="graph-wrap">
          <div>
            <GraphCanvas graph={graph} selected={selected} onSelect={setSelected} />
            <div className="legend">{Object.entries(TYPE_LABELS).map(([t, l]) => <span key={t} style={{ "--c": COLORS[t] }}>{l}</span>)}</div>
          </div>
          <aside className="panel">
            <header><h2>{node ? node.label : "Détails"}</h2></header>
            <div className="body stack">
              {!node && <p className="muted">{graph.nodes.length} nœuds, {graph.edges.length} liens. Sélectionnez un nœud.</p>}
              {node && (<>
                <div className="row gap-sm wrap"><span className="badge off">{TYPE_LABELS[node.type]}</span>{node.score != null && <ScoreChip score={node.score} />}</div>
                <div className="row gap-sm wrap">
                  {node.id !== graph.center && <button className="btn" onClick={() => navigate(`/graph?type=${node.type}&id=${node.entity_id}`)}>Recentrer ici</button>}
                  {["ioc", "vulnerability", "technique"].includes(node.type) && <Link to={entityPath({ type: node.type, id: node.entity_id, label: node.label.split(" ")[0], sub: node.label.split(" ")[0] })}>Ouvrir la fiche</Link>}
                </div>
                <ul className="rels">{edgesOfNode.map((e) => (
                  <li key={e.id}><div className="row gap-sm wrap"><span className={`badge ${e.status === "confirmed" ? "status-success" : "status-partial"}`}>{e.status === "confirmed" ? "Confirmée" : "Supposée"}</span>
                    <span className="muted">{byId[e.from]?.label} {e.relation_type} {byId[e.to]?.label}</span></div><div className="why">{e.justification}</div></li>))}</ul>
              </>)}
            </div>
          </aside>
        </div>
      )}
    </>
  );
}
