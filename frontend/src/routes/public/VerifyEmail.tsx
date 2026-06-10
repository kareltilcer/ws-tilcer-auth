import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, APIError } from '../../api/client';

export function VerifyEmail() {
  const [params] = useSearchParams();
  const tok = params.get('token') || '';
  const [state, setState] = useState<'pending' | 'ok' | 'err'>('pending');
  const [msg, setMsg] = useState('');

  useEffect(() => {
    if (!tok) { setState('err'); setMsg('missing token'); return; }
    (async () => {
      try {
        await api('/verify-email', { method: 'POST', json: { token: tok } });
        setState('ok');
      } catch (e) {
        setState('err');
        setMsg(e instanceof APIError ? e.message : 'verification failed');
      }
    })();
  }, [tok]);

  return (
    <div className="card" style={{ maxWidth: 420, margin: '40px auto' }}>
      <h2>verify email</h2>
      {state === 'pending' && <p className="muted">verifying…</p>}
      {state === 'ok' && <><p>email verified ✓</p><Link to="/login">log in</Link></>}
      {state === 'err' && <p className="error">{msg}</p>}
    </div>
  );
}
