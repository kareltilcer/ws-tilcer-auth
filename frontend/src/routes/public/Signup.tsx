import { useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useAuth } from '../../auth/AuthContext';
import { APIError } from '../../api/client';

export function Signup() {
  const [params] = useSearchParams();
  const nav = useNavigate();
  const { signup } = useAuth();
  const [site, setSite] = useState(params.get('site') || '');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [err, setErr] = useState('');
  const [ok, setOk] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await signup(site, email, password, displayName);
      setOk(true);
    } catch (e) {
      if (e instanceof APIError) setErr(e.message);
      else setErr('unexpected error');
    }
  }

  if (ok) {
    return (
      <div className="card" style={{ maxWidth: 420, margin: '40px auto' }}>
        <h2>check your email</h2>
        <p className="muted">we sent a verification link to {email}.</p>
        <button onClick={() => nav(`/login?site=${site}`)}>back to login</button>
      </div>
    );
  }

  return (
    <div className="card" style={{ maxWidth: 420, margin: '40px auto' }}>
      <h2>sign up</h2>
      <form onSubmit={onSubmit}>
        <label>site</label>
        <input value={site} onChange={(e) => setSite(e.target.value)} placeholder="blog" required />
        <label>display name</label>
        <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} required />
        <label>email</label>
        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
        <label>password (≥ 12 chars)</label>
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} />
        {err && <div className="error">{err}</div>}
        <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
          <button type="submit">sign up</button>
          <button type="button" className="secondary" onClick={() => nav(`/login?site=${site}`)}>back to login</button>
        </div>
      </form>
    </div>
  );
}
