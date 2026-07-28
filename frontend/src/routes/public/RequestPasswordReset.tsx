import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, APIError } from '../../api/client';
import { loginLink } from './loginLink';

// RequestPasswordReset is the "forgot password" entry point. It calls
// POST /password/reset-request, which always returns 200 (no user enumeration),
// so we show the same neutral confirmation regardless of whether the account
// exists. site is required — resets are always scoped to a specific site.
export function RequestPasswordReset() {
  const [params] = useSearchParams();
  const [site, setSite] = useState(params.get('site') || '');
  const [email, setEmail] = useState('');
  const [err, setErr] = useState('');
  const [sent, setSent] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    setSubmitting(true);
    try {
      await api('/password/reset-request', { method: 'POST', json: { email, site } });
      setSent(true);
    } catch (e) {
      // No-enumeration: the account-exists and account-missing branches all reply
      // 200, so a 4xx (e.g. a 429 rate-limit or an unknown-site validation error)
      // is likewise uncorrelated with account existence — collapse it into the
      // same neutral "check your email" screen. A 5xx is different: it signals a
      // genuine server-side outage (DB down, mailer misconfigured), so surface it
      // rather than telling the user a link was sent when nothing was.
      if (e instanceof APIError && e.status < 500) setSent(true);
      else setErr('unexpected error, please try again');
    } finally {
      setSubmitting(false);
    }
  }

  const loginTo = loginLink(site);

  if (sent) {
    return (
      <div className="card" style={{ maxWidth: 420, margin: '40px auto' }}>
        <h2>check your email</h2>
        <p className="muted">if an account exists for {email}, we sent a reset link. it expires in 1 hour.</p>
        <Link to={loginTo}>back to login</Link>
      </div>
    );
  }

  return (
    <div className="card" style={{ maxWidth: 420, margin: '40px auto' }}>
      <h2>reset password</h2>
      <p className="muted">enter your email and we'll send a reset link.</p>
      <form onSubmit={onSubmit}>
        <label>site</label>
        <input value={site} onChange={(e) => setSite(e.target.value)} placeholder="blog" required />
        <label>email</label>
        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
        {err && <div className="error">{err}</div>}
        <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
          <button type="submit" disabled={submitting}>{submitting ? 'sending…' : 'send reset link'}</button>
          <Link to={loginTo} className="secondary" style={{ alignSelf: 'center' }}>back to login</Link>
        </div>
      </form>
    </div>
  );
}
