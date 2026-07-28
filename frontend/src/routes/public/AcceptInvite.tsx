import { SetPasswordForm } from './SetPasswordForm';

// AcceptInvite backs the /invite?token=…&site=… link in admin invite emails. The
// invitee sets their first password; POST /invite/accept consumes the token and
// verifies + activates the account, after which they can log in. site is present
// for single_site invitees so the post-accept "log in" link targets their site.
export function AcceptInvite() {
  return (
    <SetPasswordForm
      title="accept invite"
      intro="set a password to finish setting up your account."
      endpoint="/invite/accept"
      submitLabel="set password"
      submittingLabel="setting…"
      errorFallback="could not set password"
      missingTokenMsg="missing invite token"
      successTitle="you're all set"
      successBody="password set ✓"
    />
  );
}
