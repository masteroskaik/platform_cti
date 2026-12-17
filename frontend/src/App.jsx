import { Navigate, Route, Routes } from "react-router-dom";
import { useAuth } from "./auth";
import Layout from "./Layout";
import { Loading } from "./ui";
import { AlertDetail, Alerts } from "./pages/Alerts";
import Assets from "./pages/Assets";
import Assistant from "./pages/Assistant";
import AuditLog from "./pages/AuditLog";
import Exchange from "./pages/Exchange";
import Graph from "./pages/Graph";
import Hunting from "./pages/Hunting";
import { IocDetail, Iocs } from "./pages/Iocs";
import Mitre from "./pages/Mitre";
import Reports from "./pages/Reports";
import Dashboard from "./pages/Dashboard";
import Login from "./pages/Login";
import Sources from "./pages/Sources";
import Users from "./pages/Users";
import VulnerabilityDetail from "./pages/VulnerabilityDetail";
import Vulnerabilities from "./pages/Vulnerabilities";

function Protected({ roles, children }) {
  const { user, loading, hasRole } = useAuth();
  if (loading) return <Loading label="Vérification de la session…" />;
  if (!user) return <Navigate to="/login" replace />;
  if (roles && !hasRole(...roles)) return <Navigate to="/" replace />;
  return children;
}

export default function App() {
  const { user } = useAuth();
  return (
    <Routes>
      <Route path="/login" element={user ? <Navigate to="/" replace /> : <Login />} />
      <Route
        element={
          <Protected>
            <Layout />
          </Protected>
        }
      >
        <Route index element={<Dashboard />} />
        <Route path="vulnerabilities" element={<Vulnerabilities />} />
        <Route path="vulnerabilities/:cveId" element={<VulnerabilityDetail />} />
        <Route path="alerts" element={<Alerts />} />
        <Route path="alerts/:id" element={<AlertDetail />} />
        <Route path="iocs" element={<Iocs />} />
        <Route path="iocs/:id" element={<IocDetail />} />
        <Route path="graph" element={<Graph />} />
        <Route path="mitre" element={<Mitre />} />
        <Route path="hunting" element={<Hunting />} />
        <Route path="assistant" element={<Assistant />} />
        <Route path="reports" element={<Reports />} />
        <Route path="sources" element={<Sources />} />
        <Route path="assets" element={<Protected roles={["admin", "cti_analyst", "soc_analyst"]}><Assets /></Protected>} />
        <Route path="exchange" element={<Protected roles={["admin", "cti_analyst", "soc_analyst"]}><Exchange /></Protected>} />
        <Route path="users" element={<Protected roles={["admin"]}><Users /></Protected>} />
        <Route path="audit" element={<Protected roles={["admin"]}><AuditLog /></Protected>} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
