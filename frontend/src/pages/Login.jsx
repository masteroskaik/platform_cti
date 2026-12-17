import { useEffect, useState } from "react";
import { useAuth } from "../auth";
import { BrandMark } from "../Layout";
import { ErrorNote } from "../ui";

export default function Login() {
  const { login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [slow, setSlow] = useState(false);
  const [error, setError] = useState(null);

  // L'hébergement gratuit met le serveur en veille : on prévient si la réponse tarde.
  useEffect(() => {
    if (!busy) return setSlow(false);
    const id = setTimeout(() => setSlow(true), 4000);
    return () => clearTimeout(id);
  }, [busy]);

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(email.trim(), password);
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  }

  return (
    <div className="login">
      <div className="panel login-card body">
        <div className="brand">
          <BrandMark size={34} />
          <span>
            Plateforme CTI
            <small>Veille sur les menaces</small>
          </span>
        </div>
        <form onSubmit={submit}>
          <h1>Connexion</h1>
          <ErrorNote error={error} />
          <label>
            Adresse e-mail
            <input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
          </label>
          <label>
            Mot de passe
            <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
          </label>
          <button className="btn primary" disabled={busy}>
            {busy ? "Connexion en cours…" : "Se connecter"}
          </button>
          {slow && <p className="muted">Le serveur démarre, cela peut prendre jusqu'à une minute. Ne fermez pas la page.</p>}
        </form>
      </div>
    </div>
  );
}
