import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, APIError } from '../../api/client';
import { loginLink } from './loginLink';

export interface SetPasswordFormProps {
  title: string; // form heading + missing-token heading
  intro: string; // muted line under the form heading
  endpoint: string; // POST target that consumes the token
  submitLabel: string; // idle button text
  submittingLabel: string; // in-flight button text
  errorFallback: string; // shown when an API error carries no message
  missingTokenMsg: string; // shown when ?token= is absent
  successTitle: string; // heading on the done screen
  successBody: string; // body on the done screen
}

// SetPasswordForm is the shared body of the two token-gated "set a password"
// flows — accept-invite and reset-password. Both read ?token= (and an optional
// ?site=, used only to point the post-submit "log in" link at the right per-site
// page — the token alone identifies the account server-side), POST
// { token, new_password } to their endpoint, and render the same
// missing-token / success / form states; only the copy and endpoint differ.
// Keeping them in one place means a change to the password rules, the mismatch
// message, or the markup lands once instead of drifting across two files.
export function SetPasswordForm(props: SetPasswordFormProps) {
  const [params] = useSearchParams();
  const tok = params.get('token') || '';
  const site = params.get('site') || '';
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [err, setErr] = useState('');
  const [ok, setOk] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    if (password !== confirm) {
      setErr('passwords do not match');
      return;
    }
    setSubmitting(true);
    try {
      await api(props.endpoint, { method: 'POST', json: { token: tok, new_password: password } });
      setOk(true);
    } catch (e) {
      setErr(e instanceof APIError ? e.message : props.errorFallback);
    } finally {
      setSubmitting(false);
    }
  }

  const loginTo = loginLink(site);

  if (!tok) {
    return (
      <div className="card" style={{ maxWidth: 420, margin: '40px auto' }}>
        <h2>{props.title}</h2>
        <p className="error">{props.missingTokenMsg}</p>
      </div>
    );
  }

  if (ok) {
    return (
      <div className="card" style={{ maxWidth: 420, margin: '40px auto' }}>
        <h2>{props.successTitle}</h2>
        <p>{props.successBody}</p>
        <Link to={loginTo}>log in</Link>
      </div>
    );
  }

  return (
    <div className="card" style={{ maxWidth: 420, margin: '40px auto' }}>
      <h2>{props.title}</h2>
      <p className="muted">{props.intro}</p>
      <form onSubmit={onSubmit}>
        <label>new password (≥ 12 chars)</label>
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} />
        <label>confirm password</label>
        <input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required minLength={12} />
        {err && <div className="error">{err}</div>}
        <div style={{ marginTop: 12 }}>
          <button type="submit" disabled={submitting}>{submitting ? props.submittingLabel : props.submitLabel}</button>
        </div>
      </form>
    </div>
  );
}
