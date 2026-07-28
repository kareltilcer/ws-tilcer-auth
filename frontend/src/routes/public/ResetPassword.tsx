import { SetPasswordForm } from './SetPasswordForm';

// ResetPassword backs the /password/reset-confirm?token=…&site=… link in reset
// emails. POST /password/reset-confirm sets a new password and revokes all of the
// account's existing sessions. site is carried only to point the "log in" link
// back at the right per-site page; the token alone identifies the account.
export function ResetPassword() {
  return (
    <SetPasswordForm
      title="reset password"
      intro="choose a new password for your account."
      endpoint="/password/reset-confirm"
      submitLabel="reset password"
      submittingLabel="updating…"
      errorFallback="could not reset password"
      missingTokenMsg="missing reset token"
      successTitle="password updated"
      successBody="password updated ✓ you've been signed out everywhere."
    />
  );
}
