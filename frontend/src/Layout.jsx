import { useEffect, useState } from "react";
import { Bell, Bug, Crosshair, Database, FileText, LayoutDashboard, LogOut, Menu, MessagesSquare, Moon, Network, ScrollText, Server, Share2, Shield, Sun, Target, Users, X } from "lucide-react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { ROLE_LABELS, useAuth } from "./auth";

/** Logo : un radar dont l'aiguille balaie en continu (signature visuelle de la veille). */
export function BrandMark({ size = 28 }) {
  return (
    <svg className="brandmark" width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <circle cx="16" cy="16" r="13" stroke="currentColor" strokeWidth="2" opacity="0.35" />
      <circle cx="16" cy="16" r="7" stroke="currentColor" strokeWidth="2" opacity="0.6" />
      <g className="sweep">
        <path d="M16 16 L27 9" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" />
      </g>
      <circle cx="16" cy="16" r="2.4" fill="currentColor" />
    </svg>
  );
}

const NAV = [
  { group: "Analyse" },
  { to: "/", label: "Tableau de bord", icon: LayoutDashboard, end: true },
  { to: "/alerts", label: "Alertes", icon: Bell },
  { to: "/vulnerabilities", label: "Vulnérabilités", icon: Bug },
  { to: "/iocs", label: "Indicateurs", icon: Target },
  { to: "/graph", label: "Graphe", icon: Network },
  { to: "/mitre", label: "MITRE ATT&CK", icon: Shield },
  { to: "/hunting", label: "Chasse", icon: Crosshair },
  { to: "/assistant", label: "Assistant IA", icon: MessagesSquare },
  { to: "/reports", label: "Rapports", icon: FileText },
  { group: "Données" },
  { to: "/sources", label: "Sources et collectes", icon: Database },
  { to: "/assets", label: "Actifs et journaux", icon: Server, roles: ["admin", "cti_analyst", "soc_analyst"] },
  { to: "/exchange", label: "STIX / TAXII", icon: Share2, roles: ["admin", "cti_analyst", "soc_analyst"] },
  { group: "Administration", roles: ["admin"] },
  { to: "/users", label: "Utilisateurs", icon: Users, roles: ["admin"] },
  { to: "/audit", label: "Journal d'audit", icon: ScrollText, roles: ["admin"] },
];

function currentTheme() {
  const forced = document.documentElement.dataset.theme;
  if (forced) return forced;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

/** Bascule clair / sombre ; le choix est mémorisé (si le navigateur le permet). */
export function ThemeToggle() {
  const [theme, setTheme] = useState(currentTheme);
  function toggle() {
    const next = theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem("cti-theme", next);
    } catch {
      /* stockage indisponible : le choix vaut pour cette session seulement */
    }
    setTheme(next);
  }
  const label = theme === "dark" ? "Passer au thème clair" : "Passer au thème sombre";
  return (
    <button className="btn icon" onClick={toggle} aria-label={label} title={label}>
      {theme === "dark" ? <Sun aria-hidden="true" /> : <Moon aria-hidden="true" />}
    </button>
  );
}

export default function Layout() {
  const { user, logout, hasRole } = useAuth();
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const [open, setOpen] = useState(false);

  // Le tiroir se ferme à chaque navigation et avec la touche Échap.
  useEffect(() => setOpen(false), [pathname]);
  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => e.key === "Escape" && setOpen(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  return (
    <div className="app">
      <header className="topbar">
        <button className="btn icon" onClick={() => setOpen(true)} aria-label="Ouvrir le menu" aria-expanded={open} aria-controls="sidebar">
          <Menu aria-hidden="true" />
        </button>
        <div className="brand">
          <BrandMark size={26} />
          <span>Plateforme CTI</span>
        </div>
      </header>
      {open && <div className="scrim" onClick={() => setOpen(false)} aria-hidden="true" />}
      <aside id="sidebar" className={`sidebar${open ? " open" : ""}`}>
        <button className="btn icon close-btn" onClick={() => setOpen(false)} aria-label="Fermer le menu">
          <X aria-hidden="true" />
        </button>
        <div className="brand">
          <BrandMark />
          <span>
            Plateforme CTI
            <small>Veille sur les menaces</small>
          </span>
        </div>
        <nav className="nav" aria-label="Navigation principale">
          {NAV.filter((item) => !item.roles || hasRole(...item.roles)).map(({ group, to, label, icon: Icon, end }) =>
            group ? (
              <div key={group} className="nav-title">{group}</div>
            ) : (
              <NavLink key={to} to={to} end={end}>
                <Icon aria-hidden="true" />
                {label}
              </NavLink>
            ),
          )}
        </nav>
        <div className="me">
          <div className="row between">
            <div>
              <strong>{user.full_name}</strong>
              <span className="muted">{ROLE_LABELS[user.role] || user.role}</span>
            </div>
            <ThemeToggle />
          </div>
          <button
            className="btn"
            onClick={() => {
              logout();
              navigate("/login");
            }}
          >
            <LogOut aria-hidden="true" /> Se déconnecter
          </button>
        </div>
      </aside>
      <main className="main">
        {/* La clé relance l'animation d'entrée à chaque changement de page. */}
        <div key={pathname} className="page">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
