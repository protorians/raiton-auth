# Catalogue d'erreurs `@raiton/auth`

[English](./errors.md) | **Français**

Les codes sont stables. Ils ne varient jamais selon l'existence d'un compte et
sont exposés dans l'enveloppe d'erreur Raiton (`code`, `status`, `message`,
`docsUrl`). Aucun secret, mot de passe, jeton ou pile d'appels n'est renvoyé en
production.

| Code | HTTP | Signification |
|------|------|---------------|
| `AUTH_CONFIG_INVALID` | 500 | Configuration incohérente ou invalide. |
| `AUTH_CAPABILITY_UNKNOWN` | 500 | Capacité inconnue. |
| `AUTH_CAPABILITY_DEPENDENCY` | 500 | Dépendance de capacité manquante. |
| `AUTH_SECRET_MISSING` | 500 | Secret d'environnement absent. |
| `AUTH_ADAPTER_INCOMPLETE` | 500 | Adaptateur incomplet pour une capacité active. |
| `AUTH_INVALID_CREDENTIALS` | 401 | Identifiants invalides (réponse générique). |
| `AUTH_ACCOUNT_DISABLED` | 401 | Compte inactif. |
| `AUTH_ACCOUNT_DELETED` | 401 | Compte supprimé. |
| `AUTH_ACCOUNT_LOCKED` | 423 | Verrouillage temporaire après échecs. |
| `AUTH_TOO_MANY_ATTEMPTS` | 429 | Limitation de débit. |
| `AUTH_IDENTIFIER_CONFLICT` | 409 | Email, nom d'utilisateur ou code déjà utilisé. |
| `AUTH_PASSWORD_WEAK` | 422 | Politique de mot de passe non respectée. |
| `AUTH_OLD_PASSWORD_INVALID` | 403 | Ancien mot de passe incorrect. |
| `AUTH_PIN_INVALID` | 401 | Code PIN invalide. |
| `AUTH_PIN_LOCKED` | 423 | Code PIN verrouillé. |
| `AUTH_SESSION_MISSING` | 401 | Session absente. |
| `AUTH_SESSION_EXPIRED` | 401 | Session ou jeton expiré. |
| `AUTH_SESSION_UNKNOWN` | 401 | Session non reconnue ou appareil divergent. |
| `AUTH_SESSION_REVOKED` | 401 | Session révoquée. |
| `AUTH_REFRESH_INVALID` | 401 | Refresh token invalide. |
| `AUTH_REFRESH_REUSED` | 401 | Réutilisation détectée, famille révoquée. |
| `AUTH_TENANT_REQUIRED` | 403 | Organisation obligatoire. |
| `AUTH_TENANT_FORBIDDEN` | 403 | Organisation inexistante ou étrangère. |
| `AUTH_PERMISSION_DENIED` | 403 | Permission RBAC refusée. |
| `AUTH_ROLE_INVALID` | 422 | Niveau, matrice ou rôle invalide. |
| `AUTH_ROLE_LAST_ADMIN` | 409 | Dernier administrateur protégé. |
| `AUTH_MEMBERSHIP_REQUIRED` | 403 | Appartenance active requise. |
| `AUTH_INVITATION_INVALID` | 410 | Invitation expirée, révoquée ou consommée. |
| `AUTH_INVITATION_TARGET` | 403 | Invitation destinée à une autre identité. |
| `AUTH_API_KEY_INVALID` | 401 | Clé API inconnue ou invalide. |
| `AUTH_API_KEY_EXPIRED` | 401 | Clé API expirée ou révoquée. |
| `AUTH_PREFERENCE_INVALID` | 422 | Préférence ou valeur typée invalide. |
| `AUTH_PREFERENCE_SCOPE` | 403 | Portée de réglage non autorisée. |
| `AUTH_SETTING_UNKNOWN` | 422 | Réglage non déclaré. |
| `AUTH_OTP_PROVIDER_MISSING` | 503 | Aucun fournisseur OTP configuré. |
| `AUTH_OTP_INVALID` | 401 | Code OTP incorrect. |
| `AUTH_OTP_EXPIRED` | 410 | Code OTP expiré. |
| `AUTH_OTP_LOCKED` | 423 | Trop de tentatives OTP. |
| `AUTH_MFA_REQUIRED` | 401 | Second facteur requis. |
| `AUTH_MFA_INVALID` | 401 | Second facteur invalide. |
| `AUTH_MFA_LAST_FACTOR` | 409 | Dernière méthode MFA protégée. |
| `AUTH_WEBAUTHN_CHALLENGE` | 401 | Défi WebAuthn invalide ou rejoué. |
| `AUTH_WEBAUTHN_ORIGIN` | 403 | Origine WebAuthn refusée. |
| `AUTH_WEBAUTHN_COUNTER` | 401 | Compteur WebAuthn en régression. |
| `AUTH_OAUTH_CLIENT_INVALID` | 401 | Client OAuth inconnu ou inactif. |
| `AUTH_OAUTH_REDIRECT_INVALID` | 400 | URI de rappel non enregistrée. |
| `AUTH_OAUTH_CODE_INVALID` | 400 | Code d'autorisation invalide ou rejoué. |
| `AUTH_OAUTH_PKCE_INVALID` | 400 | Vérificateur PKCE invalide. |
| `AUTH_OAUTH_GRANT_INVALID` | 400 | Grant OAuth non supporté. |
| `AUTH_CONSENT_REQUIRED` | 403 | Consentement requis. |
| `AUTH_CONSENT_MANDATORY` | 409 | Consentement obligatoire non révocable. |
| `AUTH_DOCUMENT_UNPUBLISHED` | 422 | Document légal non courant ou non effectif. |
| `AUTH_PRIVACY_REQUEST_INVALID` | 422 | Demande RGPD invalide ou non annulable. |
| `AUTH_EXPORT_TOKEN_INVALID` | 401 | Lien d'export signé invalide ou expiré. |
| `AUTH_AUDIT_IMMUTABLE` | 405 | Journal d'audit non modifiable. |
| `AUTH_QUEUE_UNAVAILABLE` | 503 | File de jobs indisponible. |
| `AUTH_RATE_LIMITED` | 429 | Limitation de débit. |
| `AUTH_IDEMPOTENCY_CONFLICT` | 409 | Opération déjà traitée. |
| `AUTH_ORM_MISMATCH` | 500 | Configuration ORM divergente du manifeste. |
| `AUTH_GENERATION_CONFLICT` | 409 | Fichier généré non marqué ou modifié. |

Les erreurs de capacité renvoient aussi la liste `available` des noms canoniques
(`foundation`, `identity`, `organizations`, `access-control`, `preferences`,
`federation`, `privacy`). Les codes historiques `001` à `007` restent acceptés en
entrée.
