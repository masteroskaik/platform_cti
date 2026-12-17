import { UserPlus } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import { ROLE_LABELS, useAuth } from "../auth";
import { ErrorNote, formatDateTime, Loading } from "../ui";

const EMPTY = { full_name: "", email: "", password: "", role: "soc_analyst" };

export default function Users() {
  const { user: me } = useAuth();
  const [users, setUsers] = useState(null);
  const [error, setError] = useState(null);
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState(EMPTY);
  const [saving, setSaving] = useState(false);

  const load = useCallback(() => api("/users").then(setUsers).catch(setError), []);
  useEffect(() => { load(); }, [load]);

  async function create(event) {
    event.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await api("/users", { method: "POST", body: form });
      setForm(EMPTY);
      setOpen(false);
      await load();
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  }

  async function patch(id, body) {
    setError(null);
    try {
      await api(`/users/${id}`, { method: "PATCH", body });
      await load();
    } catch (e) {
      setError(e);
    }
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Utilisateurs</h1>
          <p>Chaque rôle ne voit et ne fait que ce qui est nécessaire à sa mission.</p>
        </div>
        <button className="btn primary" onClick={() => setOpen((o) => !o)}>
          <UserPlus aria-hidden="true" /> Nouvel utilisateur
        </button>
      </div>
      <ErrorNote error={error} />

      {open && (
        <form className="panel body" onSubmit={create} style={{ marginBottom: 18, display: "grid", gap: 14, gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", alignItems: "end" }}>
          <label>Nom complet<input type="text" required minLength={2} value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} /></label>
          <label>Adresse e-mail<input type="email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></label>
          <label>Mot de passe (10 caractères minimum)<input type="password" required minLength={10} autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></label>
          <label>Rôle
            <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              {Object.entries(ROLE_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </label>
          <button className="btn primary" disabled={saving}>{saving ? "Création…" : "Créer le compte"}</button>
        </form>
      )}

      <section className="panel">
        {!users ? <Loading /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Nom</th><th>E-mail</th><th>Rôle</th><th>Dernière connexion</th><th>Statut</th></tr></thead>
              <tbody>
                {users.map((u) => {
                  const self = u.id === me.id;
                  return (
                    <tr key={u.id}>
                      <td><strong>{u.full_name}</strong>{self && <span className="muted"> (vous)</span>}</td>
                      <td>{u.email}</td>
                      <td>
                        <select aria-label={`Rôle de ${u.full_name}`} value={u.role} disabled={self} onChange={(e) => patch(u.id, { role: e.target.value })}>
                          {Object.entries(ROLE_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                        </select>
                      </td>
                      <td>{formatDateTime(u.last_login_at)}</td>
                      <td>
                        <button className="btn" disabled={self} onClick={() => patch(u.id, { is_active: !u.is_active })}>
                          {u.is_active ? "Désactiver" : "Réactiver"}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
