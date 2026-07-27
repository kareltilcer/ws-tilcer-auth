import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api, APIError } from '../../api/client';
import type { Site, Role } from '../../api/types';

interface SiteNotEmpty { error: 'site_not_empty'; user_count: number; deleted_user_count?: number; grant_count: number; detail?: string }

function RoleList({ siteId }: { siteId: string }) {
  const qc = useQueryClient();
  const { data } = useQuery({
    queryKey: ['admin', 'site', siteId, 'roles'],
    queryFn: () => api<Role[]>(`/admin/sites/${siteId}/roles`),
  });
  const [key, setKey] = useState('');
  const [name, setName] = useState('');
  const create = useMutation({
    mutationFn: () => api(`/admin/sites/${siteId}/roles`, { method: 'POST', json: { key, name } }),
    onSuccess: () => { setKey(''); setName(''); qc.invalidateQueries({ queryKey: ['admin', 'site', siteId, 'roles'] }); },
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/admin/roles/${id}`, { method: 'DELETE' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['admin', 'site', siteId, 'roles'] }),
  });
  return (
    <>
      <table>
        <thead><tr><th>key</th><th>name</th><th></th></tr></thead>
        <tbody>
          {data?.map((r) => (
            <tr key={r.id}><td><code>{r.key}</code></td><td>{r.name}</td><td><button className="danger" onClick={() => remove.mutate(r.id)}>remove</button></td></tr>
          ))}
        </tbody>
      </table>
      <div className="row">
        <div><label>key</label><input value={key} onChange={(e) => setKey(e.target.value)} placeholder="moderator" /></div>
        <div><label>name</label><input value={name} onChange={(e) => setName(e.target.value)} placeholder="Moderator" /></div>
        <div style={{ flex: 0 }}><button onClick={() => create.mutate()} disabled={!key || !name}>add role</button></div>
      </div>
    </>
  );
}

export function AdminSites() {
  const qc = useQueryClient();
  const { data, isLoading } = useQuery({ queryKey: ['admin', 'sites'], queryFn: () => api<Site[]>('/admin/sites') });
  const [key, setKey] = useState('');
  const [name, setName] = useState('');
  const [err, setErr] = useState('');
  const create = useMutation({
    mutationFn: () => api('/admin/sites', { method: 'POST', json: { key, name } }),
    onSuccess: () => { setKey(''); setName(''); setErr(''); qc.invalidateQueries({ queryKey: ['admin', 'sites'] }); },
    onError: (e: unknown) => setErr(e instanceof APIError ? e.message : 'failed'),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/admin/sites/${id}`, { method: 'DELETE' }),
    onSuccess: () => { setErr(''); qc.invalidateQueries({ queryKey: ['admin', 'sites'] }); },
    onError: (e: unknown) => {
      if (e instanceof APIError && e.status === 409 && e.payload && typeof e.payload === 'object') {
        const p = e.payload as SiteNotEmpty;
        const deleted = p.deleted_user_count ?? 0;
        const usersNote = deleted > 0 ? `${p.user_count} users (${deleted} soft-deleted — filter Users by status=deleted, then delete permanently)` : `${p.user_count} users`;
        setErr(`site not empty: ${usersNote}, ${p.grant_count} grants remain`);
      } else {
        setErr(e instanceof APIError ? e.message : 'failed');
      }
    },
  });
  const [openSite, setOpenSite] = useState<string | null>(null);

  if (isLoading) return <p className="muted">loading…</p>;

  return (
    <>
      <div className="card">
        <h2>sites</h2>
        {data?.length === 0 && <p className="muted">no sites yet</p>}
        {data?.map((s) => (
          <div key={s.id} style={{ borderTop: '1px solid var(--border)', paddingTop: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <strong>{s.key}</strong>
              <span className="muted">{s.name}</span>
              <span className="spacer" style={{ flex: 1 }}></span>
              <button className="secondary" onClick={() => setOpenSite(openSite === s.id ? null : s.id)}>{openSite === s.id ? 'hide roles' : 'roles'}</button>
              <button className="danger" onClick={() => remove.mutate(s.id)}>delete</button>
            </div>
            {openSite === s.id && <RoleList siteId={s.id} />}
          </div>
        ))}
      </div>

      <div className="card">
        <h3>create site</h3>
        <p className="muted">default roles seed automatically from <code>AUTH_DEFAULT_ROLES</code>.</p>
        <div className="row">
          <div><label>key (slug)</label><input value={key} onChange={(e) => setKey(e.target.value)} placeholder="blog" /></div>
          <div><label>name</label><input value={name} onChange={(e) => setName(e.target.value)} placeholder="Blog" /></div>
          <div style={{ flex: 0 }}><button onClick={() => create.mutate()} disabled={!key || !name}>create</button></div>
        </div>
        {err && <div className="error">{err}</div>}
      </div>
    </>
  );
}
