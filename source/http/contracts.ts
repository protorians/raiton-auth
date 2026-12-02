import {t} from "raiton/contracts"

export const SignUpBody = t.object({
  email: t.optional(t.string()),
  username: t.optional(t.string()),
  phone: t.optional(t.string()),
  password: t.string().min(8),
  profile: t.optional(t.any()),
})

export const SignInBody = t.object({
  identifier: t.string().min(1),
  password: t.string().min(1),
  tenantId: t.optional(t.string()),
})

export const RefreshBody = t.object({
  refreshToken: t.string().min(1),
})

export const ChangePasswordBody = t.object({
  oldPassword: t.string().min(1),
  newPassword: t.string().min(8),
})

export const PinBody = t.object({
  pin: t.string().min(4),
  oldPin: t.optional(t.string()),
})

export const ProfileBody = t.object({
  email: t.optional(t.string()),
  username: t.optional(t.string()),
  phone: t.optional(t.string()),
  profile: t.optional(t.any()),
})

export const CreateOrganizationBody = t.object({
  name: t.string().min(1),
  description: t.optional(t.string()),
  code: t.optional(t.string()),
  country: t.optional(t.string()),
  logoUrl: t.optional(t.string()),
})

export const InviteBody = t.object({
  target: t.string().min(1),
  roleId: t.optional(t.string()),
})

export const AddMemberBody = t.object({
  userId: t.string().min(1),
  roleId: t.optional(t.string()),
})

export const ApiKeyBody = t.object({
  name: t.string().min(1),
  expiresAt: t.optional(t.string()),
  type: t.optional(t.string()),
})

export const RoleBody = t.object({
  name: t.string().min(1),
  level: t.number(),
  color: t.optional(t.string()),
  permissions: t.optional(t.array(t.any())),
})

export const RolePatchBody = t.object({
  name: t.optional(t.string()),
  level: t.optional(t.number()),
  color: t.optional(t.string()),
  permissions: t.optional(t.array(t.any())),
  status: t.optional(t.string()),
})

export const PreferenceBody = t.object({
  value: t.any(),
  deviceId: t.optional(t.string()),
})

export const SettingBody = t.object({
  key: t.string().min(1),
  scope: t.string(),
  value: t.any(),
  module: t.optional(t.string()),
  deviceId: t.optional(t.string()),
  userId: t.optional(t.string()),
})

export const OtpRequestBody = t.object({
  contact: t.string().min(1),
  channel: t.string(),
  purpose: t.optional(t.string()),
})

export const OtpVerifyBody = t.object({
  contact: t.string().min(1),
  channel: t.string(),
  code: t.string().min(4),
  purpose: t.optional(t.string()),
})

export const TotpVerifyBody = t.object({
  factorId: t.string().min(1),
  code: t.string().min(6),
})

export const MfaCompleteBody = t.object({
  mfaToken: t.string().min(1),
  code: t.string().min(6),
})

export const WebAuthnRegisterBody = t.object({
  challenge: t.string(),
  credentialId: t.string(),
  publicKey: t.string(),
  counter: t.optional(t.number()),
  transports: t.optional(t.array(t.string())),
  deviceName: t.optional(t.string()),
})

export const WebAuthnAuthBody = t.object({
  challenge: t.string(),
  credentialId: t.string(),
  counter: t.number(),
})

export const OAuthClientBody = t.object({
  name: t.string().min(1),
  type: t.string(),
  redirectUris: t.array(t.string()),
  scopes: t.optional(t.array(t.string())),
})

export const OAuthAuthorizeBody = t.object({
  clientId: t.string(),
  redirectUri: t.string(),
  scopes: t.array(t.string()),
  state: t.optional(t.string()),
  codeChallenge: t.string(),
  codeChallengeMethod: t.optional(t.string()),
})

export const OAuthTokenBody = t.object({
  grant_type: t.string(),
  client_id: t.string(),
  client_secret: t.optional(t.string()),
  code: t.optional(t.string()),
  redirect_uri: t.optional(t.string()),
  code_verifier: t.optional(t.string()),
  refresh_token: t.optional(t.string()),
})

export const ConsentBody = t.object({
  documentId: t.string(),
  purpose: t.string(),
})

export const DocumentBody = t.object({
  type: t.string(),
  version: t.string(),
  language: t.optional(t.string()),
  title: t.string(),
  body: t.string(),
  effectiveAt: t.optional(t.string()),
  mandatoryPurposes: t.optional(t.array(t.string())),
})

export const View = t.any()
