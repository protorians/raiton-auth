/**
 * Stable public error catalogue.
 *
 * Codes never vary with the existence of an account and are safe to expose to
 * an API client. The HTTP status is aligned with the Raiton error catalogue.
 */
export interface AuthErrorDefinition {
  code: string
  status: number
  message: string
  docsUrl?: string
}

const DOCS = "https://github.com/protorians/raiton-auth/blob/main/docs/errors.md"

function define(code: string, status: number, message: string): AuthErrorDefinition {
  return {code, status, message, docsUrl: `${DOCS}#${code.toLowerCase()}`}
}

export const AUTH_ERRORS = {
  CONFIG_INVALID: define("AUTH_CONFIG_INVALID", 500, "La configuration d'authentification est invalide."),
  CAPABILITY_UNKNOWN: define("AUTH_CAPABILITY_UNKNOWN", 500, "La capacité demandée est inconnue."),
  CAPABILITY_DEPENDENCY: define("AUTH_CAPABILITY_DEPENDENCY", 500, "Une dépendance de capacité est manquante."),
  AUTH_REQUIRED: define("AUTH_REQUIRED", 500, "Une capacité active exige la couche d'authentification Raiton."),
  SECRET_MISSING: define("AUTH_SECRET_MISSING", 500, "Un secret requis est absent de l'environnement."),
  ADAPTER_MISSING: define("AUTH_ADAPTER_MISSING", 500, "Aucun adaptateur de persistance n'est configuré."),
  ADAPTER_INCOMPLETE: define("AUTH_ADAPTER_INCOMPLETE", 500, "L'adaptateur de persistance est incomplet."),
  INVALID_CREDENTIALS: define("AUTH_INVALID_CREDENTIALS", 401, "Identifiants invalides."),
  ACCOUNT_DISABLED: define("AUTH_ACCOUNT_DISABLED", 401, "Ce compte n'est pas actif."),
  ACCOUNT_DELETED: define("AUTH_ACCOUNT_DELETED", 401, "Ce compte n'est plus disponible."),
  ACCOUNT_LOCKED: define("AUTH_ACCOUNT_LOCKED", 423, "Trop de tentatives. Réessayez plus tard."),
  TOO_MANY_ATTEMPTS: define("AUTH_TOO_MANY_ATTEMPTS", 429, "Trop de tentatives."),
  IDENTIFIER_CONFLICT: define("AUTH_IDENTIFIER_CONFLICT", 409, "Cet identifiant est déjà utilisé."),
  PASSWORD_WEAK: define("AUTH_PASSWORD_WEAK", 422, "Le mot de passe ne respecte pas la politique."),
  OLD_PASSWORD_INVALID: define("AUTH_OLD_PASSWORD_INVALID", 403, "L'ancien mot de passe est incorrect."),
  PIN_INVALID: define("AUTH_PIN_INVALID", 401, "Code PIN invalide."),
  PIN_LOCKED: define("AUTH_PIN_LOCKED", 423, "Le code PIN est temporairement verrouillé."),
  SESSION_MISSING: define("AUTH_SESSION_MISSING", 401, "Session absente."),
  SESSION_EXPIRED: define("AUTH_SESSION_EXPIRED", 401, "Session expirée."),
  SESSION_UNKNOWN: define("AUTH_SESSION_UNKNOWN", 401, "Session non reconnue."),
  SESSION_REVOKED: define("AUTH_SESSION_REVOKED", 401, "Session révoquée."),
  REFRESH_INVALID: define("AUTH_REFRESH_INVALID", 401, "Jeton de rafraîchissement invalide."),
  REFRESH_REUSED: define("AUTH_REFRESH_REUSED", 401, "Réutilisation d'un jeton de rafraîchissement détectée."),
  TENANT_REQUIRED: define("AUTH_TENANT_REQUIRED", 403, "Une organisation est requise."),
  TENANT_FORBIDDEN: define("AUTH_TENANT_FORBIDDEN", 403, "Accès refusé."),
  PERMISSION_DENIED: define("AUTH_PERMISSION_DENIED", 403, "Permission refusée."),
  ROLE_INVALID: define("AUTH_ROLE_INVALID", 422, "Rôle invalide."),
  ROLE_LAST_ADMIN: define("AUTH_ROLE_LAST_ADMIN", 409, "Le dernier rôle administrateur ne peut pas être supprimé."),
  MEMBERSHIP_REQUIRED: define("AUTH_MEMBERSHIP_REQUIRED", 403, "Appartenance active requise."),
  INVITATION_INVALID: define("AUTH_INVITATION_INVALID", 410, "Invitation invalide ou expirée."),
  INVITATION_TARGET: define("AUTH_INVITATION_TARGET", 403, "Cette invitation ne vous est pas destinée."),
  API_KEY_INVALID: define("AUTH_API_KEY_INVALID", 401, "Clé API invalide."),
  API_KEY_EXPIRED: define("AUTH_API_KEY_EXPIRED", 401, "Clé API expirée ou révoquée."),
  PREFERENCE_INVALID: define("AUTH_PREFERENCE_INVALID", 422, "Préférence ou réglage invalide."),
  PREFERENCE_SCOPE: define("AUTH_PREFERENCE_SCOPE", 403, "Portée de réglage non autorisée."),
  SETTING_UNKNOWN: define("AUTH_SETTING_UNKNOWN", 422, "Réglage inconnu."),
  OTP_PROVIDER_MISSING: define("AUTH_OTP_PROVIDER_MISSING", 503, "Aucun fournisseur OTP n'est configuré."),
  OTP_INVALID: define("AUTH_OTP_INVALID", 401, "Code de vérification invalide."),
  OTP_EXPIRED: define("AUTH_OTP_EXPIRED", 410, "Code de vérification expiré."),
  OTP_LOCKED: define("AUTH_OTP_LOCKED", 423, "Trop de tentatives sur ce code."),
  MFA_REQUIRED: define("AUTH_MFA_REQUIRED", 401, "Un second facteur est requis."),
  MFA_INVALID: define("AUTH_MFA_INVALID", 401, "Second facteur invalide."),
  MFA_LAST_FACTOR: define("AUTH_MFA_LAST_FACTOR", 409, "La dernière méthode MFA ne peut pas être retirée."),
  WEBAUTHN_CHALLENGE: define("AUTH_WEBAUTHN_CHALLENGE", 401, "Défi WebAuthn invalide ou expiré."),
  WEBAUTHN_ORIGIN: define("AUTH_WEBAUTHN_ORIGIN", 403, "Origine WebAuthn non autorisée."),
  WEBAUTHN_COUNTER: define("AUTH_WEBAUTHN_COUNTER", 401, "Compteur WebAuthn incohérent."),
  OAUTH_CLIENT_INVALID: define("AUTH_OAUTH_CLIENT_INVALID", 401, "Client OAuth inconnu ou inactif."),
  OAUTH_REDIRECT_INVALID: define("AUTH_OAUTH_REDIRECT_INVALID", 400, "URI de rappel non enregistrée."),
  OAUTH_CODE_INVALID: define("AUTH_OAUTH_CODE_INVALID", 400, "Code d'autorisation invalide."),
  OAUTH_PKCE_INVALID: define("AUTH_OAUTH_PKCE_INVALID", 400, "Vérificateur PKCE invalide."),
  OAUTH_GRANT_INVALID: define("AUTH_OAUTH_GRANT_INVALID", 400, "Grant OAuth non supporté."),
  CONSENT_REQUIRED: define("AUTH_CONSENT_REQUIRED", 403, "Consentement obligatoire."),
  CONSENT_MANDATORY: define("AUTH_CONSENT_MANDATORY", 409, "Ce consentement obligatoire ne peut pas être retiré."),
  DOCUMENT_UNPUBLISHED: define("AUTH_DOCUMENT_UNPUBLISHED", 422, "Document légal non publié."),
  PRIVACY_REQUEST_INVALID: define("AUTH_PRIVACY_REQUEST_INVALID", 422, "Demande de confidentialité invalide."),
  EXPORT_TOKEN_INVALID: define("AUTH_EXPORT_TOKEN_INVALID", 401, "Lien d'export invalide ou expiré."),
  AUDIT_IMMUTABLE: define("AUTH_AUDIT_IMMUTABLE", 405, "Le journal d'audit est immuable."),
  QUEUE_UNAVAILABLE: define("AUTH_QUEUE_UNAVAILABLE", 503, "La file de traitement est indisponible."),
  RATE_LIMITED: define("AUTH_RATE_LIMITED", 429, "Trop de requêtes."),
  IDEMPOTENCY_CONFLICT: define("AUTH_IDEMPOTENCY_CONFLICT", 409, "Cette opération a déjà été traitée."),
  NOT_IMPLEMENTED: define("AUTH_NOT_IMPLEMENTED", 501, "Cette opération n'est pas encore implémentée."),
  CONFIG_ORM_MISMATCH: define("AUTH_ORM_MISMATCH", 500, "La configuration ORM diverge du manifeste de persistance."),
  GENERATION_CONFLICT: define("AUTH_GENERATION_CONFLICT", 409, "Un fichier généré a été modifié ou n'est pas marqué."),
} as const

export type AuthErrorCode = (typeof AUTH_ERRORS)[keyof typeof AUTH_ERRORS]["code"]

export class AuthError extends Error {
  public readonly code: string
  public readonly status: number
  public readonly details?: Record<string, unknown>
  public readonly docsUrl: string

  constructor(
    definition: AuthErrorDefinition | string,
    details?: Record<string, unknown>,
    message?: string,
  ) {
    const resolved = typeof definition === "string"
      ? Object.values(AUTH_ERRORS).find(error => error.code === definition)
        ?? AUTH_ERRORS.NOT_IMPLEMENTED
      : definition
    super(message ?? resolved.message)
    this.name = "AuthError"
    this.code = resolved.code
    this.status = resolved.status
    this.details = details
    this.docsUrl = resolved.docsUrl ?? DOCS
  }

  toJSON(): Record<string, unknown> {
    return {
      error: true,
      code: this.code,
      status: this.status,
      message: this.message,
      ...(this.details ? {details: this.details} : {}),
      docsUrl: this.docsUrl,
    }
  }
}

export function isAuthError(error: unknown): error is AuthError {
  return error instanceof AuthError
    || Boolean(error && typeof error === "object" && (error as any).name === "AuthError" && typeof (error as any).code === "string")
}

export function errorFor(code: string): AuthErrorDefinition {
  return Object.values(AUTH_ERRORS).find(error => error.code === code) ?? AUTH_ERRORS.NOT_IMPLEMENTED
}
