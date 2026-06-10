import { useState } from 'react';
import { useAuth } from '../../auth/AuthContext';
import { api, APIError } from '../../api/client';

export function Security() {
  const { me } = useAuth();
  const [enroll, setEnroll] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [code, setCode] = useState('');
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [err, setErr] = useState('');

  async function start() {
    setErr('');
    try {
      setEnroll(await api('/me/totp/start', { method: 'POST', json: {} }));
    } catch (e) {
      setErr(e instanceof APIError ? e.message : 'failed');
    }
  }
  async function confirm() {
    setErr('');
    try {
      const out = await api<{ backup_codes: string[] }>('/me/totp/confirm', { method: 'POST', json: { code } });
      setBackupCodes(out.backup_codes);
    } catch (e) {
      setErr(e instanceof APIError ? e.message : 'failed');
    }
  }
  async function disable() {
    setErr('');
    try {
      await api('/me/totp/disable', { method: 'POST', json: { code } });
      setEnroll(null); setBackupCodes(null); setCode('');
    } catch (e) {
      setErr(e instanceof APIError ? e.message : 'failed');
    }
  }

  return (
    <div className="card">
      <h2>two-factor authentication</h2>
      {me?.totp_enabled ? (
        <>
          <p>TOTP is <strong>enabled</strong> on this account.</p>
          <label>current TOTP code to disable</label>
          <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="123456" />
          <button className="danger" onClick={disable}>disable</button>
        </>
      ) : enroll ? (
        <>
          <p>scan this URI in your authenticator app, then enter the 6-digit code:</p>
          <code style={{ display: 'block', wordBreak: 'break-all', padding: 8, background: '#0d1117', borderRadius: 6 }}>{enroll.otpauth_uri}</code>
          <p className="muted">secret: {enroll.secret}</p>
          <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="123456" />
          {backupCodes && (
            <>
              <p>your backup codes (shown once):</p>
              <ul>{backupCodes.map((c) => <li key={c}><code>{c}</code></li>)}</ul>
            </>
          )}
          {!backupCodes && <button onClick={confirm}>confirm</button>}
        </>
      ) : (
        <button onClick={start}>enable TOTP</button>
      )}
      {err && <div className="error">{err}</div>}
    </div>
  );
}
