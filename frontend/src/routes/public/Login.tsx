import { useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useAuth } from '../../auth/AuthContext';
import { APIError } from '../../api/client';

export function Login() {
  const [params] = useSearchParams();
  const nav = useNavigate();
  const { loginPassword, loginMfa } = useAuth();
  const [site, setSite] = useState(params.get('site') || '');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [err, setErr] = useState('');
  const [mfa, setMfa] = useState<string | null>(null);
  const [code, setCode] = useState('');

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      if (mfa) {
        await loginMfa(mfa, code);
        nav('/me');
        return;
      }
      const res = await loginPassword(site, email, password);
      if ('mfa_required' in res) {
        setMfa(res.mfa_token);
      } else {
        nav('/me');
      }
    } catch (e) {
      if (e instanceof APIError) setErr(e.message);
      else setErr('unexpected error');
    }
  }

  return (
    <div className="card" style={{ maxWidth: 420, margin: '40px auto' }}>
      <h2>{mfa ? 'enter your 2FA code' : 'log in'}</h2>
      <form onSubmit={onSubmit}>
        {!mfa && (
          <>
            <label>site</label>
            <input value={site} onChange={(e) => setSite(e.target.value)} placeholder="blog" required />
            <label>email</label>
            <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
            <label>password</label>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} />
          </>
        )}
        {mfa && (
          <>
            <label>code (6 digits) or backup</label>
            <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="123456" />
          </>
        )}
        {err && <div className="error">{err}</div>}
        <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
          <button type="submit">{mfa ? 'verify' : 'log in'}</button>
          {!mfa && <button type="button" className="secondary" onClick={() => nav(`/signup?site=${encodeURIComponent(site)}`)}>sign up</button>}
        </div>
        {!mfa && (
          <p className="muted" style={{ marginTop: 12 }}>
            <Link to={`/password/reset${site ? `?site=${encodeURIComponent(site)}` : ''}`}>forgot password?</Link>
          </p>
        )}
      </form>
    </div>
  );
}
