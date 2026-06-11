import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api, APIError } from '../../api/client';
import type { Site, ServiceClient, ServiceClientWithSecret } from '../../api/types';

// V2 (PRD §3.5, FR-20). Per-service BE→BE credentials bound to one site;
// plaintext secret is shown ONCE on create/rotate, never retrievable again.
export function AdminServiceClients() {
  const qc = useQueryClient();
  const clients = useQuery({ queryKey: ['admin', 'service-clients'], queryFn: () => api<ServiceClient[]>('/admin/service-clients') });
  const sites = useQuery({ queryKey: ['admin', 'sites'], queryFn: () => api<Site[]>('/admin/sites') });

  const [key, setKey] = useState('');
  const [name, setName] = useState('');
  const [siteId, setSiteId] = useState('');
  const [err, setErr] = useState('');
  const [lastSecret, setLastSecret] = useState<{ key: string; secret: string; intent: 'created' | 'rotated' } | null>(null);

  const create = useMutation({
    mutationFn: () => api<ServiceClientWithSecret>('/admin/service-clients', { method: 'POST', json: { key, name, site_id: siteId } }),
    onSuccess: (data) => {
      setKey(''); setName(''); setSiteId(''); setErr('');
      setLastSecret({ key: data.key, secret: data.secret, intent: 'created' });
      qc.invalidateQueries({ queryKey: ['admin', 'service-clients'] });
    },
    onError: (e: unknown) => setErr(e instanceof APIError ? e.message : 'failed'),
  });

  const rotate = useMutation({
    mutationFn: (id: string) => api<ServiceClientWithSecret>(`/admin/service-clients/${id}/rotate`, { method: 'POST' }),
    onSuccess: (data) => {
      setErr('');
      setLastSecret({ key: data.key, secret: data.secret, intent: 'rotated' });
      qc.invalidateQueries({ queryKey: ['admin', 'service-clients'] });
    },
    onError: (e: unknown) => setErr(e instanceof APIError ? e.message : 'failed'),
  });

  const remove = useMutation({
    mutationFn: (id: string) => api(`/admin/service-clients/${id}`, { method: 'DELETE' }),
    onSuccess: () => { setErr(''); qc.invalidateQueries({ queryKey: ['admin', 'service-clients'] }); },
    onError: (e: unknown) => setErr(e instanceof APIError ? e.message : 'failed'),
  });

  if (clients.isLoading) return <p className="muted">loading…</p>;

  const siteKeyById = (id: string) => sites.data?.find((s) => s.id === id)?.key ?? id;

  return (
    <>
      {lastSecret && (
        <div className="card" style={{ borderColor: 'var(--accent, #4caf50)' }}>
          <h3>secret for <code>{lastSecret.key}</code> ({lastSecret.intent})</h3>
          <p className="muted">
            Store this in the consumer's env (e.g. <code>FIN_AUTH_SERVICE_SECRET</code>).
            You will not see it again — rotate to issue a new one.
          </p>
          <pre style={{ background: 'var(--muted-bg, #f5f5f5)', padding: 12, overflowX: 'auto' }}><code>{lastSecret.secret}</code></pre>
          <div className="row">
            <button onClick={() => { void navigator.clipboard.writeText(lastSecret.secret); }}>copy</button>
            <button className="secondary" onClick={() => setLastSecret(null)}>I've stored it</button>
          </div>
        </div>
      )}

      <div className="card">
        <h2>service clients</h2>
        {clients.data?.length === 0 && <p className="muted">no service clients yet</p>}
        {(clients.data?.length ?? 0) > 0 && (
          <table>
            <thead>
              <tr>
                <th>key</th>
                <th>name</th>
                <th>site</th>
                <th>status</th>
                <th>last used</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {clients.data?.map((c) => (
                <tr key={c.id}>
                  <td><code>{c.key}</code></td>
                  <td>{c.name}</td>
                  <td><code>{c.site_key ?? siteKeyById(c.site_id)}</code></td>
                  <td>{c.status}</td>
                  <td className="muted">{c.last_used_at ?? 'never'}</td>
                  <td>
                    <button onClick={() => rotate.mutate(c.id)}>rotate</button>
                    {' '}
                    <button className="danger" onClick={() => remove.mutate(c.id)}>delete</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <h3>create service client</h3>
        <p className="muted">
          A new client is bound to exactly one site and gets a fresh secret. The secret is shown once.
        </p>
        <div className="row">
          <div><label>key (slug)</label><input value={key} onChange={(e) => setKey(e.target.value)} placeholder="fin" /></div>
          <div><label>name</label><input value={name} onChange={(e) => setName(e.target.value)} placeholder="Fin" /></div>
          <div>
            <label>site</label>
            <select value={siteId} onChange={(e) => setSiteId(e.target.value)}>
              <option value="">choose a site…</option>
              {sites.data?.map((s) => <option key={s.id} value={s.id}>{s.key}</option>)}
            </select>
          </div>
          <div style={{ flex: 0 }}>
            <button onClick={() => create.mutate()} disabled={!key || !name || !siteId || create.isPending}>
              {create.isPending ? 'creating…' : 'create'}
            </button>
          </div>
        </div>
        {err && <div className="error">{err}</div>}
      </div>
    </>
  );
}
