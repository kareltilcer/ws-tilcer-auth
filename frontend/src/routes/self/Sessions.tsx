import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';

interface Session {
  id: string;
  user_agent: string;
  ip: string;
  last_site?: string | null;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  current: boolean;
}

export function Sessions() {
  const qc = useQueryClient();
  const { data, isLoading, error } = useQuery({
    queryKey: ['me', 'sessions'],
    queryFn: () => api<Session[]>('/me/sessions'),
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api(`/me/sessions/${id}`, { method: 'DELETE' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['me', 'sessions'] }),
  });

  if (isLoading) return <p className="muted">loading…</p>;
  if (error) return <p className="error">failed to load sessions</p>;

  return (
    <div className="card">
      <h2>active sessions</h2>
      <table>
        <thead><tr><th>ua</th><th>ip</th><th>last site</th><th>last seen</th><th></th></tr></thead>
        <tbody>
          {data?.length === 0 && <tr><td colSpan={5} className="muted">no active sessions</td></tr>}
          {data?.map((s) => (
            <tr key={s.id}>
              <td>{s.user_agent || <span className="muted">—</span>}</td>
              <td>{s.ip || <span className="muted">—</span>}</td>
              <td>{s.last_site || <span className="muted">—</span>}</td>
              <td>{new Date(s.last_seen_at).toLocaleString()}</td>
              <td><button className="danger" onClick={() => revoke.mutate(s.id)} disabled={revoke.isPending}>revoke</button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
