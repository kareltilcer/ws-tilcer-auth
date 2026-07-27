import { useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api, APIError } from '../../api/client';
import type { UserDetail as UserDetailT, PromotionConflict, Site, Role } from '../../api/types';

export function AdminUserDetail() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { data, isLoading } = useQuery({
    queryKey: ['admin', 'user', id],
    queryFn: () => api<UserDetailT>(`/admin/users/${id}`),
    enabled: !!id,
  });

  const [type, setType] = useState<'superuser' | 'multi_site' | 'single_site'>('multi_site');
  const [conflicts, setConflicts] = useState<PromotionConflict | null>(null);
  const [err, setErr] = useState('');
  const [delErr, setDelErr] = useState('');

  const del = useMutation({
    mutationFn: (hard: boolean) => api(`/admin/users/${id}${hard ? '?hard=true' : ''}`, { method: 'DELETE' }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['admin', 'users'] });
      navigate('/admin/users');
    },
    onError: (e: unknown) => {
      if (e instanceof APIError && e.status === 409) {
        setDelErr('cannot delete: at least one active superuser must remain');
      } else {
        setDelErr(e instanceof APIError ? e.message : 'failed to delete');
      }
    },
  });

  const restore = useMutation({
    mutationFn: () => api(`/admin/users/${id}/restore`, { method: 'POST' }),
    onSuccess: () => {
      setDelErr('');
      qc.invalidateQueries({ queryKey: ['admin', 'users'] });
      qc.invalidateQueries({ queryKey: ['admin', 'user', id] });
    },
    onError: (e: unknown) => {
      if (e instanceof APIError && e.status === 409) {
        setDelErr('cannot restore: that email is now used by another active account');
      } else {
        setDelErr(e instanceof APIError ? e.message : 'failed to restore');
      }
    },
  });

  const promote = useMutation({
    mutationFn: (newType: typeof type) => api(`/admin/users/${id}/promote`, { method: 'POST', json: { type: newType } }),
    onSuccess: () => {
      setConflicts(null);
      qc.invalidateQueries({ queryKey: ['admin', 'user', id] });
    },
    onError: (e: unknown) => {
      if (e instanceof APIError && e.status === 409 && e.payload && typeof e.payload === 'object' && 'conflicts' in e.payload) {
        setConflicts(e.payload as PromotionConflict);
        setErr('');
      } else {
        setErr(e instanceof APIError ? e.message : 'failed');
        setConflicts(null);
      }
    },
  });

  if (isLoading || !data) return <p className="muted">loading…</p>;

  return (
    <>
      <div className="card">
        <h2>{data.email}</h2>
        <p className="muted">
          <span className={`chip ${data.type === 'superuser' ? 'super' : data.type === 'multi_site' ? 'multi' : 'single'}`}>{data.type}</span>
          · status {data.status} · verified {data.email_verified ? 'yes' : 'no'} · totp {data.totp_enabled ? 'on' : 'off'}
        </p>

        <h3>grants by site</h3>
        <GrantsManager userId={data.id} userType={data.type} boundSiteId={data.site_id ?? null} grants={data.roles || {}} />
      </div>

      <div className="card">
        <h3>promote / demote</h3>
        <p className="muted">multi_site/superuser require the email to be globally free (FR-18). conflicts are shown below if any.</p>
        <div className="row">
          <div>
            <label>target type</label>
            <select value={type} onChange={(e) => setType(e.target.value as typeof type)}>
              <option value="multi_site">multi_site</option>
              <option value="superuser">superuser</option>
              <option value="single_site">single_site</option>
            </select>
          </div>
          <div style={{ flex: 0 }}>
            <button onClick={() => promote.mutate(type)} disabled={promote.isPending}>promote</button>
          </div>
        </div>
        {err && <div className="error">{err}</div>}
        {conflicts && (
          <div style={{ marginTop: 12 }}>
            <p className="error">{conflicts.detail}</p>
            <table>
              <thead><tr><th>email</th><th>type</th><th>site</th></tr></thead>
              <tbody>
                {conflicts.conflicts.map((c) => (
                  <tr key={c.id}><td>{c.email}</td><td>{c.type}</td><td>{c.site_key || '—'}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <h3>danger zone</h3>
        {data.status === 'deleted' ? (
          <>
            <p className="muted">
              this account is soft-deleted. restore brings it back
              ({data.email_verified ? 'active' : 'as pending verification'}), or you can hard-delete it
              permanently. you can also just invite <code>{data.email}</code> again from the users page to start fresh.
            </p>
            <div className="row">
              <div style={{ flex: 0 }}>
                <button
                  disabled={restore.isPending || del.isPending}
                  onClick={() => restore.mutate()}
                >
                  restore user
                </button>
              </div>
              <div style={{ flex: 0 }}>
                <button
                  className="danger"
                  disabled={restore.isPending || del.isPending}
                  onClick={() => {
                    if (window.confirm(`Permanently delete ${data.email}? This removes the record for good and cannot be undone.`)) {
                      del.mutate(true);
                    }
                  }}
                >
                  hard-delete permanently
                </button>
              </div>
            </div>
          </>
        ) : (
          <>
            <p className="muted">
              soft-delete keeps the record (restorable later) and frees the email for re-use; hard-delete removes it
              permanently. both revoke all of the user's sessions.
            </p>
            <div className="row">
              <div style={{ flex: 0 }}>
                <button
                  className="danger"
                  disabled={del.isPending}
                  onClick={() => {
                    if (window.confirm(`Soft-delete ${data.email}? This revokes all of their sessions; you can restore it later.`)) {
                      del.mutate(false);
                    }
                  }}
                >
                  delete user
                </button>
              </div>
              <div style={{ flex: 0 }}>
                <button
                  className="danger"
                  disabled={del.isPending}
                  onClick={() => {
                    if (window.confirm(`Permanently hard-delete ${data.email}? This cannot be undone.`)) {
                      del.mutate(true);
                    }
                  }}
                >
                  hard-delete permanently
                </button>
              </div>
            </div>
          </>
        )}
        {delErr && <div className="error">{delErr}</div>}
      </div>
    </>
  );
}

function GrantsManager({
  userId,
  userType,
  boundSiteId,
  grants,
}: {
  userId: string;
  userType: UserDetailT['type'];
  boundSiteId: string | null;
  grants: Record<string, string[]>;
}) {
  const qc = useQueryClient();
  const [err, setErr] = useState('');

  const { data: sites } = useQuery({
    queryKey: ['admin', 'sites'],
    queryFn: () => api<Site[]>('/admin/sites'),
  });

  const invalidate = () => qc.invalidateQueries({ queryKey: ['admin', 'user', userId] });

  const revoke = useMutation({
    mutationFn: (vars: { site_key: string; role_key: string }) =>
      api(`/admin/users/${userId}/roles`, { method: 'DELETE', json: vars }),
    onSuccess: () => { setErr(''); invalidate(); },
    onError: (e: unknown) => setErr(e instanceof APIError ? e.message : 'failed to revoke'),
  });

  const revokeSite = useMutation({
    mutationFn: async (site_key: string) => {
      const roleKeys = grants[site_key] || [];
      for (const role_key of roleKeys) {
        await api(`/admin/users/${userId}/roles`, { method: 'DELETE', json: { site_key, role_key } });
      }
    },
    onSuccess: () => { setErr(''); invalidate(); },
    onError: (e: unknown) => setErr(e instanceof APIError ? e.message : 'failed to revoke'),
  });

  const siteEntries = Object.entries(grants);
  const siteKeyById = new Map<string, string>((sites || []).map((s) => [s.id, s.key]));
  const boundSiteKey = boundSiteId ? siteKeyById.get(boundSiteId) ?? null : null;

  return (
    <>
      {siteEntries.length === 0 ? (
        <p className="muted">no grants</p>
      ) : (
        <table>
          <thead><tr><th>site</th><th>roles</th><th></th></tr></thead>
          <tbody>
            {siteEntries.map(([site, roleKeys]) => (
              <tr key={site}>
                <td>
                  {site}
                  {boundSiteKey === site && <span className="muted"> (bound)</span>}
                </td>
                <td>
                  {roleKeys.map((rk) => (
                    <span key={rk} style={{ display: 'inline-flex', alignItems: 'center', gap: 4, marginRight: 8 }}>
                      <code>{rk}</code>
                      <button
                        className="secondary"
                        style={{ padding: '0 6px' }}
                        disabled={revoke.isPending || revokeSite.isPending}
                        onClick={() => revoke.mutate({ site_key: site, role_key: rk })}
                        title={`revoke ${rk} on ${site}`}
                      >×</button>
                    </span>
                  ))}
                </td>
                <td>
                  <button
                    className="danger"
                    disabled={revoke.isPending || revokeSite.isPending}
                    onClick={() => {
                      if (window.confirm(`Remove all roles on ${site}?`)) revokeSite.mutate(site);
                    }}
                  >remove site</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <AddGrantForm
        userId={userId}
        userType={userType}
        boundSiteId={boundSiteId}
        sites={sites || []}
        onError={setErr}
        onDone={invalidate}
      />
      {err && <div className="error">{err}</div>}
    </>
  );
}

function AddGrantForm({
  userId,
  userType,
  boundSiteId,
  sites,
  onError,
  onDone,
}: {
  userId: string;
  userType: UserDetailT['type'];
  boundSiteId: string | null;
  sites: Site[];
  onError: (msg: string) => void;
  onDone: () => void;
}) {
  const eligibleSites = userType === 'single_site' && boundSiteId
    ? sites.filter((s) => s.id === boundSiteId)
    : sites;

  const [siteId, setSiteId] = useState<string>(eligibleSites.length === 1 ? eligibleSites[0].id : '');
  const [roleId, setRoleId] = useState('');

  const { data: roles } = useQuery({
    queryKey: ['admin', 'site', siteId, 'roles'],
    queryFn: () => api<Role[]>(`/admin/sites/${siteId}/roles`),
    enabled: !!siteId,
  });

  const grant = useMutation({
    mutationFn: () => api(`/admin/users/${userId}/roles`, { method: 'POST', json: { role_id: roleId } }),
    onSuccess: () => { setRoleId(''); onError(''); onDone(); },
    onError: (e: unknown) => onError(e instanceof APIError ? e.message : 'failed to grant'),
  });

  return (
    <div className="row" style={{ marginTop: 12 }}>
      <div>
        <label>site</label>
        <select
          value={siteId}
          onChange={(e) => { setSiteId(e.target.value); setRoleId(''); }}
          disabled={eligibleSites.length <= 1 && siteId !== ''}
        >
          <option value="">— pick a site —</option>
          {eligibleSites.map((s) => <option key={s.id} value={s.id}>{s.key}</option>)}
        </select>
      </div>
      <div>
        <label>role</label>
        <select value={roleId} onChange={(e) => setRoleId(e.target.value)} disabled={!siteId}>
          <option value="">— pick a role —</option>
          {(roles || []).map((r) => <option key={r.id} value={r.id}>{r.key}</option>)}
        </select>
      </div>
      <div style={{ flex: 0 }}>
        <button onClick={() => grant.mutate()} disabled={!roleId || grant.isPending}>add grant</button>
      </div>
    </div>
  );
}
