// Wire types — aligned with backend/openapi.yaml.

export type UserType = 'superuser' | 'multi_site' | 'single_site';
export type UserStatus = 'pending_verification' | 'active' | 'disabled' | 'deleted';

export interface UserPublic {
  id: string;
  email: string;
  email_verified: boolean;
  display_name: string;
  type: UserType;
  site_id?: string | null;
  site_key?: string | null;
  status: UserStatus;
  totp_enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface UserDetail extends UserPublic {
  roles: Record<string, string[]>;
}

export interface TokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  site: string;
}

export interface MfaChallenge {
  mfa_required: true;
  mfa_token: string;
}

export interface Site {
  id: string;
  key: string;
  name: string;
  description?: string;
  created_at: string;
}

export interface Role {
  id: string;
  site_id: string;
  key: string;
  name: string;
  created_at: string;
}

export interface UserPage {
  items: UserPublic[];
  next_cursor: string | null;
}

export interface PromotionConflict {
  error: 'email_in_use';
  detail: string;
  conflicts: UserPublic[];
}

// V2 — BE→BE service client registry (PRD §3.5, FR-20).
export interface ServiceClient {
  id: string;
  key: string;
  name: string;
  site_id: string;
  site_key?: string;
  status: 'active' | 'disabled';
  last_used_at: string | null;
  created_at: string;
}

export interface ServiceClientInput {
  key: string;
  name: string;
  site_id: string;
}

// Returned only on create / rotate — the plaintext secret is shown once and
// must be copied immediately; auth stores only its hash.
export interface ServiceClientWithSecret extends ServiceClient {
  secret: string;
}
