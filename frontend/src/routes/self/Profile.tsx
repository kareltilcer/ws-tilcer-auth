import { useState } from 'react';
import { useAuth } from '../../auth/AuthContext';
import { api, APIError } from '../../api/client';
import type { UserPublic } from '../../api/types';

export function Profile() {
  const { me, site, switchSite } = useAuth();
  const [displayName, setDisplayName] = useState(me?.display_name || '');
  const [email, setEmail] = useState('');
  const [err, setErr] = useState('');
  const [ok, setOk] = useState(false);

  async function onSave(e: React.FormEvent) {
    e.preventDefault();
    setErr(''); setOk(false);
    try {
      await api<UserPublic>('/me', { method: 'PATCH', json: { display_name: displayName, ...(email ? { email } : {}) } });
      setOk(true);
    } catch (e) {
      setErr(e instanceof APIError ? e.message : 'save failed');
    }
  }

  const isMulti = me?.type === 'multi_site' || me?.type === 'superuser';
  const grantSites = Object.keys(me?.roles || {});

  return (
    <>
      <div className="card">
        <h2>profile</h2>
        <p className="muted">type <span className={`chip ${me?.type === 'superuser' ? 'super' : me?.type === 'multi_site' ? 'multi' : 'single'}`}>{me?.type}</span> · current site <code>{site}</code></p>
        <form onSubmit={onSave}>
          <label>display name</label>
          <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
          <label>change email (triggers re-verification)</label>
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder={me?.email} />
          {ok && <div className="muted">saved ✓</div>}
          {err && <div className="error">{err}</div>}
          <button type="submit">save</button>
        </form>
      </div>

      {isMulti && grantSites.length > 0 && (
        <div className="card">
          <h2>switch site</h2>
          <p className="muted">re-mints a token for the chosen site without re-login (FR-8).</p>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {grantSites.map((s) => (
              <button key={s} className={s === site ? '' : 'secondary'} onClick={() => switchSite(s)}>{s}</button>
            ))}
          </div>
        </div>
      )}
    </>
  );
}
