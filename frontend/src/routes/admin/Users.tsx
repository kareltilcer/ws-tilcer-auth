import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api, APIError } from '../../api/client';
import type { UserPage, Site, UserType } from '../../api/types';

export function AdminUsers() {
  const [filter, setFilter] = useState({ type: '', status: '', q: '', site: '' });
  const { data, isLoading, error } = useQuery({
    queryKey: ['admin', 'users', filter],
    queryFn: () => {
      const sp = new URLSearchParams();
      if (filter.type) sp.set('type', filter.type);
      if (filter.status) sp.set('status', filter.status);
      if (filter.q) sp.set('q', filter.q);
      if (filter.site) sp.set('site', filter.site);
      return api<UserPage>('/admin/users?' + sp.toString());
    },
  });
  return (
    <>
    <InviteUserCard />
    <div className="card">
      <h2>users</h2>
      <div className="row">
        <div>
          <label>type</label>
          <select value={filter.type} onChange={(e) => setFilter({ ...filter, type: e.target.value })}>
            <option value="">any</option>
            <option value="superuser">superuser</option>
            <option value="multi_site">multi_site</option>
            <option value="single_site">single_site</option>
          </select>
        </div>
        <div>
          <label>status</label>
          <select value={filter.status} onChange={(e) => setFilter({ ...filter, status: e.target.value })}>
            <option value="">any (excludes deleted)</option>
            <option value="active">active</option>
            <option value="pending_verification">pending_verification</option>
            <option value="disabled">disabled</option>
            <option value="deleted">deleted</option>
          </select>
        </div>
        <div>
          <label>site key</label>
          <input value={filter.site} onChange={(e) => setFilter({ ...filter, site: e.target.value })} placeholder="blog" />
        </div>
        <div>
          <label>email prefix</label>
          <input value={filter.q} onChange={(e) => setFilter({ ...filter, q: e.target.value })} />
        </div>
      </div>

      {isLoading && <p className="muted">loading…</p>}
      {error && <p className="error">failed to load</p>}
      {data && (
        <table>
          <thead><tr><th>email</th><th>type</th><th>status</th><th>site</th><th></th></tr></thead>
          <tbody>
            {data.items.length === 0 && <tr><td colSpan={5} className="muted">no users match</td></tr>}
            {data.items.map((u) => (
              <tr key={u.id}>
                <td>{u.email}</td>
                <td><span className={`chip ${u.type === 'superuser' ? 'super' : u.type === 'multi_site' ? 'multi' : 'single'}`}>{u.type}</span></td>
                <td>{u.status}</td>
                <td>{u.site_key || <span className="muted">—</span>}</td>
                <td><Link to={`/admin/users/${u.id}`}>open</Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
    </>
  );
}

function InviteUserCard() {
  const qc = useQueryClient();
  const { data: sites } = useQuery({ queryKey: ['admin', 'sites'], queryFn: () => api<Site[]>('/admin/sites') });
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [type, setType] = useState<UserType>('multi_site');
  const [siteId, setSiteId] = useState('');
  const [mode, setMode] = useState<'invite' | 'password'>('invite');
  const [password, setPassword] = useState('');
  const [err, setErr] = useState('');
  const [ok, setOk] = useState('');

  const create = useMutation({
    mutationFn: () => {
      const body: Record<string, unknown> = {
        email: email.trim(),
        display_name: displayName.trim(),
        type,
      };
      if (type === 'single_site') body.site_id = siteId;
      if (mode === 'invite') body.send_invite = true;
      else body.password = password;
      return api('/admin/users', { method: 'POST', json: body });
    },
    onSuccess: () => {
      setOk(mode === 'invite' ? `invite sent to ${email}` : `user ${email} created with temp password`);
      setErr('');
      setEmail(''); setDisplayName(''); setPassword(''); setSiteId('');
      qc.invalidateQueries({ queryKey: ['admin', 'users'] });
    },
    onError: (e: unknown) => {
      setOk('');
      if (e instanceof APIError && e.status === 409) setErr('email already in use');
      else setErr(e instanceof APIError ? e.message : 'failed');
    },
  });

  const canSubmit =
    email.trim() !== '' &&
    displayName.trim() !== '' &&
    (type !== 'single_site' || siteId !== '') &&
    (mode === 'invite' || password.length >= 12);

  return (
    <div className="card">
      <h2>invite user</h2>
      <p className="muted">sends an invite email by default; the recipient sets their own password. switch to “temp password” to create the account immediately.</p>
      <div className="row">
        <div><label>email</label><input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="user@example.com" /></div>
        <div><label>display name</label><input value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="Jane Doe" /></div>
        <div>
          <label>type</label>
          <select value={type} onChange={(e) => setType(e.target.value as UserType)}>
            <option value="multi_site">multi_site</option>
            <option value="single_site">single_site</option>
            <option value="superuser">superuser</option>
          </select>
        </div>
        {type === 'single_site' && (
          <div>
            <label>site</label>
            <select value={siteId} onChange={(e) => setSiteId(e.target.value)}>
              <option value="">— pick a site —</option>
              {sites?.map((s) => <option key={s.id} value={s.id}>{s.key}</option>)}
            </select>
          </div>
        )}
      </div>
      <div className="row">
        <div>
          <label>provisioning</label>
          <select value={mode} onChange={(e) => setMode(e.target.value as 'invite' | 'password')}>
            <option value="invite">send invite email</option>
            <option value="password">set temp password</option>
          </select>
        </div>
        {mode === 'password' && (
          <div>
            <label>temp password (min 12 chars)</label>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </div>
        )}
        <div style={{ flex: 0 }}>
          <button onClick={() => create.mutate()} disabled={!canSubmit || create.isPending}>
            {mode === 'invite' ? 'send invite' : 'create user'}
          </button>
        </div>
      </div>
      {err && <div className="error">{err}</div>}
      {ok && <p className="muted" style={{ color: 'var(--ok)' }}>{ok}</p>}
    </div>
  );
}
