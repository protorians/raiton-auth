import type {CapabilityId, CapabilityInput, TenantIsolation} from "../types.ts"

export const MODEL_VERSION = 1
export const GENERATOR_VERSION = "0.1.0"

export type EntityScope = "G" | "T" | "O"
export type FieldType = "uuid" | "string" | "text" | "number" | "boolean" | "timestamp" | "json" | "enum"

export interface CanonicalField {
  name: string
  type: FieldType
  nullable?: boolean
  unique?: boolean
  index?: boolean
  reference?: string
  sensitivity?: "public" | "personal" | "hashed" | "encrypted"
  default?: string | number | boolean | null
}

export interface CanonicalEntity {
  name: string
  table: string
  capability: CapabilityId
  scope: EntityScope
  softDelete: boolean
  appendOnly?: boolean
  fields: CanonicalField[]
  constraints: string[]
  indexes: string[]
  dependencies: string[]
}

function field(name: string, type: FieldType, options: Partial<CanonicalField> = {}): CanonicalField {
  return {name, type, ...options}
}

function base(): CanonicalField[] {
  return [
    field("id", "uuid", {unique: true}),
    field("created_at", "timestamp"),
    field("updated_at", "timestamp"),
  ]
}

function tenant(): CanonicalField[] {
  return [field("tenant_id", "uuid", {nullable: true, index: true})]
}

function entity(
  name: string,
  table: string,
  capability: CapabilityId,
  scope: EntityScope,
  fields: CanonicalField[],
  options: Partial<CanonicalEntity> = {},
): CanonicalEntity {
  return {
    name,
    table,
    capability,
    scope,
    softDelete: options.softDelete ?? true,
    appendOnly: options.appendOnly ?? false,
    fields: [...base(), ...fields],
    constraints: options.constraints ?? [],
    indexes: options.indexes ?? [],
    dependencies: options.dependencies ?? [],
  }
}

export const CANONICAL_ENTITIES: CanonicalEntity[] = [
  // 002 — identity
  entity("AuthUser", "auth_user", "identity", "O", [
    field("username", "string", {nullable: true}),
    field("email", "string", {nullable: true, sensitivity: "personal"}),
    field("email_verified_at", "timestamp", {nullable: true}),
    field("phone", "string", {nullable: true, sensitivity: "personal"}),
    field("phone_verified_at", "timestamp", {nullable: true}),
    field("status", "enum"),
    field("business_id", "string", {nullable: true, unique: true}),
    field("last_organization_id", "uuid", {nullable: true}),
    field("profile", "json", {nullable: true, sensitivity: "personal"}),
    field("metadata", "json", {nullable: true}),
    field("deleted_at", "timestamp", {nullable: true}),
    ...tenant(),
  ], {
    constraints: ["uq(tenant_id, lower(email))", "uq(tenant_id, username)", "uq(tenant_id, business_id)"],
    indexes: ["idx(auth_user_status)"],
  }),
  entity("AuthUserProfile", "auth_user_profile", "identity", "O", [
    field("user_id", "uuid", {reference: "AuthUser", unique: true}),
    field("first_name", "string", {nullable: true, sensitivity: "personal"}),
    field("last_name", "string", {nullable: true, sensitivity: "personal"}),
    field("country", "string", {nullable: true}),
    field("city", "string", {nullable: true}),
    field("address", "string", {nullable: true, sensitivity: "personal"}),
    field("birth_date", "timestamp", {nullable: true, sensitivity: "personal"}),
    field("gender", "string", {nullable: true}),
    field("avatar_url", "string", {nullable: true}),
    field("contact_preferences", "json", {nullable: true}),
  ], {dependencies: ["AuthUser"]}),
  entity("AuthUserPhone", "auth_user_phone", "identity", "O", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("prefix", "string"),
    field("number", "string", {sensitivity: "personal"}),
    field("type", "string", {nullable: true}),
    field("is_default", "boolean", {default: false}),
    field("verified_at", "timestamp", {nullable: true}),
    ...tenant(),
  ], {constraints: ["uq(tenant_id, prefix, number)"], dependencies: ["AuthUser"]}),
  entity("AuthCredential", "auth_credential", "identity", "O", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("type", "enum"),
    field("secret_hash", "string", {sensitivity: "hashed"}),
    field("algorithm", "string"),
    field("status", "enum"),
    field("last_used_at", "timestamp", {nullable: true}),
  ], {indexes: ["idx(user_id, type)"], dependencies: ["AuthUser"]}),
  entity("AuthCredentialHistory", "auth_credential_history", "identity", "O", [
    field("credential_id", "uuid", {reference: "AuthCredential", index: true}),
    field("secret_hash", "string", {sensitivity: "hashed"}),
    field("algorithm", "string"),
    field("replaced_at", "timestamp"),
  ], {dependencies: ["AuthCredential"]}),
  entity("AuthDevice", "auth_device", "identity", "T", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("fingerprint_hash", "string", {sensitivity: "hashed"}),
    field("user_agent", "string", {nullable: true}),
    field("last_token_hash", "string", {nullable: true, sensitivity: "hashed"}),
    field("expires_at", "timestamp", {nullable: true}),
    field("status", "enum"),
  ], {constraints: ["uq(user_id, fingerprint_hash)"], dependencies: ["AuthUser"]}),
  entity("AuthSession", "auth_session", "identity", "T", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("device_id", "uuid", {nullable: true, reference: "AuthDevice"}),
    field("token_hash", "string", {sensitivity: "hashed", unique: true}),
    field("fingerprint_hash", "string", {nullable: true, sensitivity: "hashed"}),
    field("network", "string", {nullable: true, sensitivity: "personal"}),
    field("user_agent", "string", {nullable: true}),
    field("last_seen_at", "timestamp"),
    field("expires_at", "timestamp", {index: true}),
    field("status", "enum"),
    field("oauth_client_id", "string", {nullable: true}),
    ...tenant(),
  ], {dependencies: ["AuthUser", "AuthDevice"]}),
  entity("AuthRefreshToken", "auth_refresh_token", "identity", "T", [
    field("session_id", "uuid", {reference: "AuthSession", index: true}),
    field("token_hash", "string", {sensitivity: "hashed", unique: true}),
    field("family_id", "uuid", {index: true}),
    field("device_id", "uuid", {nullable: true, reference: "AuthDevice"}),
    field("expires_at", "timestamp", {index: true}),
    field("consumed_at", "timestamp", {nullable: true}),
    field("replaced_by_id", "uuid", {nullable: true}),
    field("revoked_at", "timestamp", {nullable: true}),
    field("status", "enum"),
    ...tenant(),
  ], {dependencies: ["AuthSession", "AuthDevice"]}),
  entity("AuthSecurityEvent", "auth_security_event", "identity", "O", [
    field("type", "string"),
    field("actor_id", "uuid", {nullable: true}),
    field("result", "string"),
    field("ip", "string", {nullable: true, sensitivity: "personal"}),
    field("device_id", "uuid", {nullable: true}),
    field("occurred_at", "timestamp"),
    field("metadata", "json", {nullable: true}),
    ...tenant(),
  ], {appendOnly: true, softDelete: false}),

  // 003 — organizations
  entity("AuthOrganization", "auth_organization", "organizations", "G", [
    field("parent_id", "uuid", {nullable: true, reference: "AuthOrganization", index: true}),
    field("root_id", "uuid", {nullable: true, reference: "AuthOrganization", index: true}),
    field("name", "string"),
    field("code", "string", {nullable: true, unique: true}),
    field("description", "text", {nullable: true}),
    field("country", "string", {nullable: true}),
    field("logo_url", "string", {nullable: true}),
    field("owner_id", "uuid"),
    field("status", "enum"),
    field("capabilities", "json", {nullable: true}),
    field("deleted_at", "timestamp", {nullable: true}),
  ], {constraints: ["uq(code)"]}),
  entity("AuthOrganizationProfile", "auth_organization_profile", "organizations", "G", [
    field("organization_id", "uuid", {reference: "AuthOrganization", unique: true}),
    field("name", "string"),
    field("description", "text", {nullable: true}),
    field("code", "string", {nullable: true}),
    field("country", "string", {nullable: true}),
    field("logo_url", "string", {nullable: true}),
    field("public_settings", "json", {nullable: true}),
  ], {dependencies: ["AuthOrganization"]}),
  entity("AuthMembership", "auth_membership", "organizations", "G", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("organization_id", "uuid", {reference: "AuthOrganization", index: true}),
    field("is_founder", "boolean", {default: false}),
    field("status", "enum"),
    field("quota", "number", {nullable: true}),
    field("joined_at", "timestamp"),
  ], {constraints: ["uq(user_id, organization_id)"], dependencies: ["AuthUser", "AuthOrganization"]}),
  entity("AuthInvitation", "auth_invitation", "organizations", "G", [
    field("organization_id", "uuid", {reference: "AuthOrganization", index: true}),
    field("inviter_id", "uuid", {reference: "AuthUser"}),
    field("target_identifier", "string", {sensitivity: "personal"}),
    field("role_id", "uuid", {nullable: true, reference: "AuthRole"}),
    field("token_hash", "string", {sensitivity: "hashed", unique: true}),
    field("expires_at", "timestamp", {index: true}),
    field("status", "enum"),
    field("accepted_at", "timestamp", {nullable: true}),
  ], {dependencies: ["AuthOrganization", "AuthUser"]}),
  entity("AuthApiKey", "auth_api_key", "organizations", "G", [
    field("organization_id", "uuid", {reference: "AuthOrganization", index: true}),
    field("name", "string"),
    field("public_id", "string", {unique: true}),
    field("secret_hash", "string", {sensitivity: "hashed"}),
    field("type", "enum"),
    field("expires_at", "timestamp", {nullable: true}),
    field("status", "enum"),
    field("last_used_at", "timestamp", {nullable: true}),
    field("created_by", "uuid"),
  ], {dependencies: ["AuthOrganization"]}),
  entity("AuthOrganizationCapability", "auth_organization_capability", "organizations", "G", [
    field("organization_id", "uuid", {reference: "AuthOrganization", index: true}),
    field("capability_id", "string"),
    field("state", "boolean"),
    field("source", "string"),
    field("expires_at", "timestamp", {nullable: true}),
    field("root_only", "boolean", {default: false}),
  ], {constraints: ["uq(organization_id, capability_id)"], dependencies: ["AuthOrganization"]}),

  // 004 — access control
  entity("AuthRole", "auth_role", "access-control", "G", [
    field("organization_id", "uuid", {nullable: true, reference: "AuthOrganization", index: true}),
    field("name", "string"),
    field("color", "string", {nullable: true}),
    field("level", "number"),
    field("permissions", "json"),
    field("status", "enum"),
    field("is_system", "boolean", {default: false}),
  ], {constraints: ["uq(organization_id, name)"], indexes: ["idx(organization_id, level)"]}),
  entity("AuthPermission", "auth_permission", "access-control", "G", [
    field("domain", "string"),
    field("action", "string"),
    field("scope", "string", {nullable: true}),
    field("origin", "string"),
    field("prerequisite", "string", {nullable: true}),
  ], {constraints: ["uq(domain, action, scope, origin)"]}),
  entity("AuthRolePermission", "auth_role_permission", "access-control", "G", [
    field("role_id", "uuid", {reference: "AuthRole", index: true}),
    field("permission_id", "uuid", {reference: "AuthPermission", index: true}),
  ], {constraints: ["pk(role_id, permission_id)"], dependencies: ["AuthRole", "AuthPermission"]}),
  entity("AuthRoleAssignment", "auth_role_assignment", "access-control", "G", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("role_id", "uuid", {reference: "AuthRole", index: true}),
    field("organization_id", "uuid", {reference: "AuthOrganization", index: true}),
    field("status", "enum"),
    field("granted_at", "timestamp"),
    field("revoked_at", "timestamp", {nullable: true}),
    field("permission_snapshot", "json", {nullable: true}),
  ], {indexes: ["idx(organization_id, role_id)"], dependencies: ["AuthUser", "AuthRole", "AuthOrganization"]}),
  entity("AuthModule", "auth_module", "access-control", "G", [
    field("name", "string", {unique: true}),
    field("installation_state", "enum"),
    field("activation_state", "enum"),
    field("domains", "json"),
    field("parent_id", "uuid", {nullable: true, reference: "AuthModule"}),
  ]),
  entity("AuthAccessDecision", "auth_access_decision", "access-control", "T", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("permission", "string"),
    field("result", "boolean"),
    field("reason", "string", {nullable: true}),
    field("occurred_at", "timestamp"),
    ...tenant(),
  ], {appendOnly: true, softDelete: false}),

  // 005 — preferences
  entity("AuthUserPreference", "auth_user_preference", "preferences", "O", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("key", "string"),
    field("value", "json"),
    field("device_id", "uuid", {nullable: true}),
    field("status", "enum"),
    ...tenant(),
  ], {constraints: ["uq(tenant_id, user_id, key, device_id)"], dependencies: ["AuthUser"]}),
  entity("AuthOrganizationPreference", "auth_organization_preference", "preferences", "G", [
    field("organization_id", "uuid", {reference: "AuthOrganization", index: true}),
    field("key", "string"),
    field("value", "json"),
    field("status", "enum"),
  ], {constraints: ["uq(organization_id, key)"], dependencies: ["AuthOrganization"]}),
  entity("AuthSettingDefinition", "auth_setting_definition", "preferences", "G", [
    field("key", "string", {unique: true}),
    field("label", "string"),
    field("description", "text", {nullable: true}),
    field("type", "enum"),
    field("allowed_scopes", "json"),
    field("default_value", "json", {nullable: true}),
    field("validation", "json", {nullable: true}),
    field("is_secret", "boolean", {default: false}),
  ]),
  entity("AuthSetting", "auth_setting", "preferences", "O", [
    field("key", "string"),
    field("scope", "enum"),
    field("type", "enum"),
    field("value", "json"),
    field("module", "string", {nullable: true}),
    field("user_id", "uuid", {nullable: true}),
    field("device_id", "uuid", {nullable: true}),
    field("organization_id", "uuid", {nullable: true}),
    field("status", "enum"),
    ...tenant(),
  ], {indexes: ["idx(key, scope)"]}),
  entity("AuthSyncConflict", "auth_sync_conflict", "preferences", "O", [
    field("key", "string", {index: true}),
    field("scope", "enum"),
    field("version", "number"),
    field("retained_value", "json"),
    field("winning_device", "uuid", {nullable: true}),
    field("occurred_at", "timestamp"),
    ...tenant(),
  ], {softDelete: false}),

  // 006 — federation and MFA
  entity("AuthOtpChallenge", "auth_otp_challenge", "federation", "O", [
    field("contact_hash", "string", {sensitivity: "hashed", index: true}),
    field("contact", "string", {nullable: true, sensitivity: "personal"}),
    field("channel", "enum"),
    field("code_hash", "string", {sensitivity: "hashed"}),
    field("expires_at", "timestamp", {index: true}),
    field("attempts", "number", {default: 0}),
    field("status", "enum"),
    field("consumed_at", "timestamp", {nullable: true}),
    field("purpose", "string", {nullable: true}),
    ...tenant(),
  ], {softDelete: false}),
  entity("AuthMfaFactor", "auth_mfa_factor", "federation", "O", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("type", "enum"),
    field("secret_encrypted", "text", {nullable: true, sensitivity: "encrypted"}),
    field("status", "enum"),
    field("last_used_at", "timestamp", {nullable: true}),
    field("label", "string", {nullable: true}),
    ...tenant(),
  ], {dependencies: ["AuthUser"]}),
  entity("AuthWebAuthnCredential", "auth_webauthn_credential", "federation", "O", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("credential_id", "string", {unique: true}),
    field("public_key", "text", {sensitivity: "encrypted"}),
    field("counter", "number", {default: 0}),
    field("transports", "json", {nullable: true}),
    field("device_name", "string", {nullable: true}),
    ...tenant(),
  ], {dependencies: ["AuthUser"]}),
  entity("AuthRecoveryCode", "auth_recovery_code", "federation", "O", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("code_hash", "string", {sensitivity: "hashed"}),
    field("used_at", "timestamp", {nullable: true}),
    field("status", "enum"),
    ...tenant(),
  ], {dependencies: ["AuthUser"]}),
  entity("AuthOAuthClient", "auth_oauth_client", "federation", "G", [
    field("client_id", "string", {unique: true}),
    field("secret_hash", "string", {nullable: true, sensitivity: "hashed"}),
    field("type", "enum"),
    field("name", "string"),
    field("redirect_uris", "json"),
    field("scopes", "json"),
    field("status", "enum"),
    field("organization_id", "uuid", {nullable: true, reference: "AuthOrganization"}),
  ]),
  entity("AuthOAuthScope", "auth_oauth_scope", "federation", "G", [
    field("name", "string", {unique: true}),
    field("label", "string"),
    field("description", "text", {nullable: true}),
    field("is_default", "boolean", {default: false}),
    field("status", "enum"),
  ]),
  entity("AuthOAuthAuthorizationCode", "auth_oauth_authorization_code", "federation", "O", [
    field("code_hash", "string", {sensitivity: "hashed", unique: true}),
    field("client_id", "string"),
    field("user_id", "uuid"),
    field("redirect_uri", "string"),
    field("pkce_challenge", "string"),
    field("scopes", "json"),
    field("expires_at", "timestamp", {index: true}),
    field("consumed_at", "timestamp", {nullable: true}),
    ...tenant(),
  ], {softDelete: false}),
  entity("AuthOAuthToken", "auth_oauth_token", "federation", "O", [
    field("token_hash", "string", {sensitivity: "hashed", unique: true}),
    field("subject", "uuid", {index: true}),
    field("client_id", "string", {index: true}),
    field("scopes", "json"),
    field("expires_at", "timestamp", {index: true}),
    field("revoked_at", "timestamp", {nullable: true}),
    field("family_id", "uuid", {index: true}),
    field("metadata", "json", {nullable: true}),
    ...tenant(),
  ], {softDelete: false}),
  entity("AuthOAuthConsent", "auth_oauth_consent", "federation", "O", [
    field("client_id", "string", {index: true}),
    field("user_id", "uuid", {index: true}),
    field("redirect_uri", "string"),
    field("scopes", "json"),
    field("status", "enum"),
    ...tenant(),
  ]),
  entity("AuthIdentityProvider", "auth_identity_provider", "federation", "G", [
    field("type", "string"),
    field("slug", "string"),
    field("configuration", "json", {sensitivity: "encrypted"}),
    field("status", "enum"),
    field("linking_rules", "json", {nullable: true}),
  ], {constraints: ["uq(type, slug)"]}),

  // 007 — privacy and audit
  entity("AuthLegalDocument", "auth_legal_document", "privacy", "O", [
    field("type", "string"),
    field("version", "string"),
    field("language", "string"),
    field("title", "string"),
    field("body", "text"),
    field("effective_at", "timestamp"),
    field("is_current", "boolean", {default: false}),
    field("hash", "string"),
    field("mandatory_purposes", "json", {nullable: true}),
    ...tenant(),
  ], {constraints: ["uq(type, version, language, tenant_id)"], indexes: ["idx(type, is_current)"]}),
  entity("AuthConsent", "auth_consent", "privacy", "O", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("document_id", "uuid", {reference: "AuthLegalDocument", index: true}),
    field("purpose", "string"),
    field("decision", "enum"),
    field("decided_at", "timestamp"),
    field("revoked_at", "timestamp", {nullable: true}),
    field("proof_ip", "string", {nullable: true, sensitivity: "personal"}),
    field("proof_device", "string", {nullable: true}),
    field("proof_user_agent", "string", {nullable: true}),
    ...tenant(),
  ], {dependencies: ["AuthUser", "AuthLegalDocument"]}),
  entity("AuthPrivacyRequest", "auth_privacy_request", "privacy", "O", [
    field("reference", "string", {unique: true}),
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("type", "enum"),
    field("status", "enum"),
    field("due_at", "timestamp", {index: true}),
    field("reason", "text", {nullable: true}),
    field("result", "json", {nullable: true}),
    field("idempotency_key", "string", {nullable: true, unique: true}),
    ...tenant(),
  ], {dependencies: ["AuthUser"]}),
  entity("AuthPrivacyRequestEvent", "auth_privacy_request_event", "privacy", "O", [
    field("request_id", "uuid", {reference: "AuthPrivacyRequest", index: true}),
    field("type", "string"),
    field("comment", "text", {nullable: true}),
    field("actor_id", "uuid", {nullable: true}),
    field("occurred_at", "timestamp"),
    ...tenant(),
  ], {appendOnly: true, softDelete: false, dependencies: ["AuthPrivacyRequest"]}),
  entity("AuthRetentionPolicy", "auth_retention_policy", "privacy", "O", [
    field("category", "string"),
    field("duration_days", "number"),
    field("legal_basis", "string", {nullable: true}),
    field("status", "enum"),
    ...tenant(),
  ], {constraints: ["uq(tenant_id, category)"]}),
  entity("AuthAuditEvent", "auth_audit_event", "privacy", "O", [
    field("type", "string", {index: true}),
    field("actor_id", "uuid", {nullable: true, index: true}),
    field("result", "enum"),
    field("occurred_at", "timestamp", {index: true}),
    field("ip", "string", {nullable: true, sensitivity: "personal"}),
    field("device_id", "uuid", {nullable: true}),
    field("correlation_id", "string", {nullable: true}),
    field("metadata", "json", {nullable: true}),
    field("category", "string", {nullable: true}),
    ...tenant(),
  ], {appendOnly: true, softDelete: false}),
  entity("AuthUserActivity", "auth_user_activity", "privacy", "O", [
    field("user_id", "uuid", {reference: "AuthUser", index: true}),
    field("action", "string"),
    field("module", "string", {nullable: true, index: true}),
    field("description", "text", {nullable: true}),
    field("status", "enum"),
    field("occurred_at", "timestamp", {index: true}),
    field("details", "json", {nullable: true}),
    ...tenant(),
  ], {dependencies: ["AuthUser"]}),
  entity("AuthSecurityNotification", "auth_security_notification", "privacy", "O", [
    field("recipient_id", "uuid", {index: true}),
    field("type", "string"),
    field("title", "string"),
    field("content", "text"),
    field("channel", "enum"),
    field("status", "enum"),
    field("sent_at", "timestamp", {nullable: true}),
    field("read_at", "timestamp", {nullable: true}),
    ...tenant(),
  ]),
]

export const ENTITY_ARTIFACTS = ["schema", "model", "entity", "repository", "migration", "mapper", "factory", "adapter"] as const
export type EntityArtifact = (typeof ENTITY_ARTIFACTS)[number]
export const DEFAULT_ARTIFACTS: EntityArtifact[] = ["schema", "model", "repository", "migration"]

export interface GenerationOptions {
  workdir: string
  orm: "prisma" | "drizzle" | "typeorm" | "kysely" | "sequelize" | "generic"
  dialect: "postgres" | "mysql" | "sqlite"
  /** Canonical names preferred; legacy numeric codes are normalized. */
  capabilities: CapabilityInput[]
  entities?: string[]
  artifacts?: EntityArtifact[]
  exclude?: string[]
  tablePrefix?: string
  tenantStrategy?: TenantIsolation
  out?: string
  mode?: "create" | "patch" | "check" | "force" | "adopt"
}

export interface GeneratedFilePlan {
  path: string
  entity: string
  artifact: EntityArtifact
  capability: CapabilityId
  content: string
  hash: string
  status: "create" | "update" | "ignore" | "conflict"
}

export interface GenerationPlan {
  schemaVersion: number
  generatorVersion: string
  orm: GenerationOptions["orm"]
  dialect: GenerationOptions["dialect"]
  tablePrefix: string
  tenantStrategy: TenantIsolation
  capabilities: CapabilityId[]
  entities: string[]
  artifacts: EntityArtifact[]
  files: GeneratedFilePlan[]
  warnings: string[]
}
