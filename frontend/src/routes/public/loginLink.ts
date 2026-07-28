// loginLink builds the path to the site-scoped login page, carrying the site key
// as a query param when we have one. A single_site invitee only learns their site
// key from the link that brought them here, so threading it onto the "log in" /
// "back to login" links lets them finish; with no site we fall back to bare
// /login. Shared by the invite/reset "set password" flow and the reset-request
// page so the derivation lives in exactly one place.
export function loginLink(site: string): string {
  return site ? `/login?site=${encodeURIComponent(site)}` : '/login';
}
