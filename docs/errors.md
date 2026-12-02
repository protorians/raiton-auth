# `@raiton/auth` error catalogue

**English** | [Français](./errors.fr.md)

Codes are stable. They never vary based on whether an account exists and are
exposed in the Raiton error envelope (`code`, `status`, `message`, `docsUrl`).
No secret, password, token or stack trace is returned in production.

| Code | HTTP | Meaning |
|------|------|---------|
| `AUTH_CONFIG_INVALID` | 500 | Inconsistent or invalid configuration. |
| `AUTH_CAPABILITY_UNKNOWN` | 500 | Unknown capability. |
| `AUTH_CAPABILITY_DEPENDENCY` | 500 | Missing capability dependency. |
| `AUTH_SECRET_MISSING` | 500 | Missing environment secret. |
| `AUTH_ADAPTER_INCOMPLETE` | 500 | Incomplete adapter for an active capability. |
| `AUTH_INVALID_CREDENTIALS` | 401 | Invalid credentials (generic response). |
| `AUTH_ACCOUNT_DISABLED` | 401 | Inactive account. |
| `AUTH_ACCOUNT_DELETED` | 401 | Deleted account. |
| `AUTH_ACCOUNT_LOCKED` | 423 | Temporary lockout after failures. |
| `AUTH_TOO_MANY_ATTEMPTS` | 429 | Rate limiting. |
| `AUTH_IDENTIFIER_CONFLICT` | 409 | Email, username or code already in use. |
| `AUTH_PASSWORD_WEAK` | 422 | Password policy not satisfied. |
| `AUTH_OLD_PASSWORD_INVALID` | 403 | Incorrect old password. |
| `AUTH_PIN_INVALID` | 401 | Invalid PIN. |
| `AUTH_PIN_LOCKED` | 423 | PIN locked. |
| `AUTH_SESSION_MISSING` | 401 | Session missing. |
| `AUTH_SESSION_EXPIRED` | 401 | Session or token expired. |
| `AUTH_SESSION_UNKNOWN` | 401 | Unrecognized session or mismatched device. |
| `AUTH_SESSION_REVOKED` | 401 | Revoked session. |
| `AUTH_REFRESH_INVALID` | 401 | Invalid refresh token. |
| `AUTH_REFRESH_REUSED` | 401 | Reuse detected, family revoked. |
| `AUTH_TENANT_REQUIRED` | 403 | Organization required. |
| `AUTH_TENANT_FORBIDDEN` | 403 | Nonexistent or foreign organization. |
| `AUTH_PERMISSION_DENIED` | 403 | RBAC permission denied. |
| `AUTH_ROLE_INVALID` | 422 | Invalid level, matrix or role. |
| `AUTH_ROLE_LAST_ADMIN` | 409 | Last administrator protected. |
| `AUTH_MEMBERSHIP_REQUIRED` | 403 | Active membership required. |
| `AUTH_INVITATION_INVALID` | 410 | Invitation expired, revoked or consumed. |
| `AUTH_INVITATION_TARGET` | 403 | Invitation intended for another identity. |
| `AUTH_API_KEY_INVALID` | 401 | Unknown or invalid API key. |
| `AUTH_API_KEY_EXPIRED` | 401 | Expired or revoked API key. |
| `AUTH_PREFERENCE_INVALID` | 422 | Invalid preference or typed value. |
| `AUTH_PREFERENCE_SCOPE` | 403 | Unauthorized setting scope. |
| `AUTH_SETTING_UNKNOWN` | 422 | Undeclared setting. |
| `AUTH_OTP_PROVIDER_MISSING` | 503 | No OTP provider configured. |
| `AUTH_OTP_INVALID` | 401 | Incorrect OTP code. |
| `AUTH_OTP_EXPIRED` | 410 | Expired OTP code. |
| `AUTH_OTP_LOCKED` | 423 | Too many OTP attempts. |
| `AUTH_MFA_REQUIRED` | 401 | Second factor required. |
| `AUTH_MFA_INVALID` | 401 | Invalid second factor. |
| `AUTH_MFA_LAST_FACTOR` | 409 | Last MFA method protected. |
| `AUTH_WEBAUTHN_CHALLENGE` | 401 | Invalid or replayed WebAuthn challenge. |
| `AUTH_WEBAUTHN_ORIGIN` | 403 | WebAuthn origin refused. |
| `AUTH_WEBAUTHN_COUNTER` | 401 | WebAuthn counter regression. |
| `AUTH_OAUTH_CLIENT_INVALID` | 401 | Unknown or inactive OAuth client. |
| `AUTH_OAUTH_REDIRECT_INVALID` | 400 | Unregistered redirect URI. |
| `AUTH_OAUTH_CODE_INVALID` | 400 | Invalid or replayed authorization code. |
| `AUTH_OAUTH_PKCE_INVALID` | 400 | Invalid PKCE verifier. |
| `AUTH_OAUTH_GRANT_INVALID` | 400 | Unsupported OAuth grant. |
| `AUTH_CONSENT_REQUIRED` | 403 | Consent required. |
| `AUTH_CONSENT_MANDATORY` | 409 | Mandatory consent cannot be revoked. |
| `AUTH_DOCUMENT_UNPUBLISHED` | 422 | Legal document not current or not effective. |
| `AUTH_PRIVACY_REQUEST_INVALID` | 422 | Invalid or non-cancellable GDPR request. |
| `AUTH_EXPORT_TOKEN_INVALID` | 401 | Invalid or expired signed export link. |
| `AUTH_AUDIT_IMMUTABLE` | 405 | Audit log is immutable. |
| `AUTH_QUEUE_UNAVAILABLE` | 503 | Job queue unavailable. |
| `AUTH_RATE_LIMITED` | 429 | Rate limited. |
| `AUTH_IDEMPOTENCY_CONFLICT` | 409 | Operation already processed. |
| `AUTH_ORM_MISMATCH` | 500 | ORM configuration diverging from the manifest. |
| `AUTH_GENERATION_CONFLICT` | 409 | Generated file unmarked or modified. |

Capability errors also return the `available` list of canonical names
(`foundation`, `identity`, `organizations`, `access-control`, `preferences`,
`federation`, `privacy`). Historical codes `001` to `007` remain accepted as
input.
