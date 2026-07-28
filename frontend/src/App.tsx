import { Link, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { useAuth } from './auth/AuthContext';
import { Login } from './routes/public/Login';
import { Signup } from './routes/public/Signup';
import { VerifyEmail } from './routes/public/VerifyEmail';
import { AcceptInvite } from './routes/public/AcceptInvite';
import { RequestPasswordReset } from './routes/public/RequestPasswordReset';
import { ResetPassword } from './routes/public/ResetPassword';
import { Profile } from './routes/self/Profile';
import { Security } from './routes/self/Security';
import { Sessions } from './routes/self/Sessions';
import { AdminUsers } from './routes/admin/Users';
import { AdminSites } from './routes/admin/Sites';
import { AdminServiceClients } from './routes/admin/ServiceClients';
import { AdminUserDetail } from './routes/admin/UserDetail';

function Nav() {
  const { me, logout } = useAuth();
  return (
    <nav className="nav">
      <span className="brand">tilcer auth</span>
      <Link to="/me">profile</Link>
      <Link to="/me/security">security</Link>
      <Link to="/me/sessions">sessions</Link>
      {me?.type === 'superuser' && <>
        <Link to="/admin/users">users</Link>
        <Link to="/admin/sites">sites</Link>
        <Link to="/admin/service-clients">service clients</Link>
      </>}
      <span className="spacer" />
      {me && (
        <>
          <span className="muted">{me.email}</span>
          <button className="secondary" onClick={() => logout()}>logout</button>
        </>
      )}
    </nav>
  );
}

function RequireAuth({ children }: { children: React.ReactNode }) {
  const { bearer, loading } = useAuth();
  const location = useLocation();
  if (loading) return <div className="shell"><p className="muted">loading…</p></div>;
  if (!bearer) return <Navigate to={`/login${location.search}`} replace />;
  return <>{children}</>;
}

function RequireSuper({ children }: { children: React.ReactNode }) {
  const { me, loading } = useAuth();
  if (loading || !me) return <div className="shell"><p className="muted">loading…</p></div>;
  if (me.type !== 'superuser') return <div className="shell"><p className="error">superuser required</p></div>;
  return <>{children}</>;
}

export function App() {
  const { bearer, loading } = useAuth();
  return (
    <div className="shell">
      {bearer && <Nav />}
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/signup" element={<Signup />} />
        <Route path="/verify-email" element={<VerifyEmail />} />
        <Route path="/invite" element={<AcceptInvite />} />
        <Route path="/password/reset" element={<RequestPasswordReset />} />
        <Route path="/password/reset-confirm" element={<ResetPassword />} />
        <Route path="/me" element={<RequireAuth><Profile /></RequireAuth>} />
        <Route path="/me/security" element={<RequireAuth><Security /></RequireAuth>} />
        <Route path="/me/sessions" element={<RequireAuth><Sessions /></RequireAuth>} />
        <Route path="/admin/users" element={<RequireAuth><RequireSuper><AdminUsers /></RequireSuper></RequireAuth>} />
        <Route path="/admin/users/:id" element={<RequireAuth><RequireSuper><AdminUserDetail /></RequireSuper></RequireAuth>} />
        <Route path="/admin/sites" element={<RequireAuth><RequireSuper><AdminSites /></RequireSuper></RequireAuth>} />
        <Route path="/admin/service-clients" element={<RequireAuth><RequireSuper><AdminServiceClients /></RequireSuper></RequireAuth>} />
        <Route path="*" element={loading ? <p className="muted">loading…</p> : <Navigate to={bearer ? '/me' : '/login'} replace />} />
      </Routes>
    </div>
  );
}
