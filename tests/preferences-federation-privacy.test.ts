import "reflect-metadata"
import {beforeEach, describe, expect, it} from "bun:test"
import {kernel} from "./helpers.ts"
import type {AuthKernel} from "../source/kernel.ts"
import {pkceChallenge, totpCode} from "../source/utils/crypto.ts"
import {registerOtpProvider, clearNotificationProviders} from "../source/services/notifications.ts"

describe("preferences and settings", () => {
  let auth: AuthKernel
  beforeEach(() => { auth = kernel() })

  it("applies device > user > organization > default precedence", async () => {
    const user = await auth.identity.signUp({email: "prefs@example.com", password: "Password1"})
    const organization = (await auth.organizations.listForUser(user.id))[0]
    await auth.preferences.setOrganizationPreference(user.id, organization.id, "ui.theme", "dark")
    await auth.preferences.setUserPreference(user.id, "ui.theme", "light", {tenantId: organization.id})
    await auth.preferences.setUserPreference(user.id, "ui.theme", "system", {deviceId: "device-1", tenantId: organization.id})

    expect((await auth.preferences.resolve(user.id, "ui.theme", {organizationId: organization.id})).source).toBe("user")
    expect((await auth.preferences.resolve(user.id, "ui.theme", {organizationId: organization.id, deviceId: "device-1"})).value).toBe("system")
    expect((await auth.preferences.resolve(user.id, "ui.theme")).value).toBe("light")
    expect((await auth.preferences.resolve(user.id, "missing.key")).source).toBe("default")
  })

  it("refuses an invalid typed value and masks a secret setting", async () => {
    const user = await auth.identity.signUp({email: "secretprefs@example.com", password: "Password1"})
    await expect(auth.preferences.setUserPreference(user.id, "ui.theme", "neon")).rejects.toMatchObject({
      code: "AUTH_PREFERENCE_INVALID",
    })
    auth.preferences.registerSetting({
      key: "provider.apiKey",
      label: "Clé",
      type: "string",
      allowedScopes: ["organization"],
      isSecret: true,
    })
    const organization = (await auth.organizations.listForUser(user.id))[0]
    await auth.preferences.setOrganizationPreference(user.id, organization.id, "provider.apiKey", "super-secret")
    const resolved = await auth.preferences.resolve(user.id, "provider.apiKey", {organizationId: organization.id})
    expect(resolved.value).toBe("[secret]")
    const row = await auth.adapter.organizationPreferences.findOne({organizationId: organization.id, key: "provider.apiKey"})
    expect(JSON.stringify(row?.value)).not.toContain("super-secret")
  })

  it("exports only the current user's preferences", async () => {
    const first = await auth.identity.signUp({email: "export1@example.com", password: "Password1"})
    const second = await auth.identity.signUp({email: "export2@example.com", password: "Password1"})
    await auth.preferences.setUserPreference(first.id, "ui.locale", "en")
    await auth.preferences.setUserPreference(second.id, "ui.locale", "de")
    const exported = await auth.preferences.export(first.id)
    expect((exported.preferences as any)["ui.locale"]).toBe("en")
    expect(JSON.stringify(exported.preferences)).not.toContain('"de"')
  })
})

describe("OTP, MFA and OAuth", () => {
  let auth: AuthKernel
  beforeEach(() => {
    clearNotificationProviders()
    auth = kernel()
  })

  it("verifies an OTP through a registered provider and refuses a replay", async () => {
    let delivered = ""
    registerOtpProvider({
      name: "test-email",
      async send(input) { delivered = input.code },
    })
    auth.config.otp.provider = "email"
    const user = await auth.identity.signUp({email: "otp@example.com", password: "Password1"})
    await auth.federation.requestOtp({contact: "otp@example.com", channel: "email", purpose: "verify-email"})
    expect(delivered).toMatch(/^\d{6}$/)
    const verified = await auth.federation.verifyOtp({contact: "otp@example.com", channel: "email", code: delivered, purpose: "verify-email"})
    expect(verified.verified).toBe(true)
    expect((await auth.adapter.users.findById(user.id))?.emailVerifiedAt).toBeTruthy()
    await expect(auth.federation.verifyOtp({contact: "otp@example.com", channel: "email", code: delivered})).rejects.toMatchObject({
      code: "AUTH_OTP_INVALID",
    })
  })

  it("enrolls TOTP, requires MFA at sign-in and accepts a recovery code", async () => {
    const user = await auth.identity.signUp({email: "mfa@example.com", password: "Password1"})
    const enrollment = await auth.federation.enrollTotp(user.id)
    const codes = await auth.federation.verifyTotpEnrollment(user.id, enrollment.factorId, totpCode(enrollment.secret))
    expect(codes.recoveryCodes.length).toBe(10)

    const challenge = await auth.identity.signIn({identifier: "mfa@example.com", password: "Password1"})
    expect(challenge.mfaRequired).toBe(true)
    expect(challenge.accessToken).toBeUndefined()
    const completed = await auth.identity.completeMfa(challenge.mfaToken!, totpCode(enrollment.secret))
    expect(completed.accessToken).toBeTruthy()

    const secondChallenge = await auth.identity.signIn({identifier: "mfa@example.com", password: "Password1"})
    const recovery = await auth.federation.completeMfa(secondChallenge.mfaToken!, codes.recoveryCodes[0])
    expect(recovery.accessToken).toBeTruthy()
  })

  it("runs an OAuth authorization code + PKCE flow and filters userinfo claims", async () => {
    await auth.federation.seedOAuthScopes()
    const user = await auth.identity.signUp({email: "oauth@example.com", password: "Password1"})
    const client = await auth.federation.registerClient("cli", {
      name: "Mobile",
      type: "public",
      redirectUris: ["https://app.example.com/callback"],
      scopes: ["openid", "profile", "email"],
    })
    await auth.federation.grantConsent(user.id, {
      clientId: client.client.clientId,
      redirectUri: "https://app.example.com/callback",
      scopes: ["openid", "email"],
    })
    const verifier = "a".repeat(64)
    const authorized = await auth.federation.authorize(user.id, {
      clientId: client.client.clientId,
      redirectUri: "https://app.example.com/callback",
      scopes: ["openid", "email"],
      codeChallenge: pkceChallenge(verifier),
      codeChallengeMethod: "S256",
    })
    expect(authorized.code).toBeTruthy()
    await expect(auth.federation.authorize(user.id, {
      clientId: client.client.clientId,
      redirectUri: "https://evil.example.com/callback",
      scopes: ["openid"],
      codeChallenge: pkceChallenge(verifier),
    })).rejects.toMatchObject({code: "AUTH_OAUTH_REDIRECT_INVALID"})

    const tokens = await auth.federation.token({
      grantType: "authorization_code",
      clientId: client.client.clientId,
      code: authorized.code,
      redirectUri: "https://app.example.com/callback",
      codeVerifier: verifier,
    })
    expect(tokens.access_token).toBeTruthy()
    const userinfo = await auth.federation.userinfo(String(tokens.access_token))
    expect(userinfo.email).toBe("oauth@example.com")
    expect(userinfo.name).toBeUndefined()
  })
})

describe("privacy and audit", () => {
  let auth: AuthKernel
  beforeEach(() => { auth = kernel() })

  it("records a versioned consent, refuses mandatory revocation and keeps the proof", async () => {
    const user = await auth.identity.signUp({email: "privacy@example.com", password: "Password1"})
    const document = await auth.privacy.publishDocument("cli", {
      type: "privacy",
      version: "1.0.0",
      title: "Politique",
      body: "Contenu",
      mandatoryPurposes: ["privacy"],
    })
    const consent = await auth.privacy.acceptConsent(user.id, {
      documentId: document.id,
      purpose: "privacy",
      accepted: true,
    })
    expect(consent.decision).toBe("accepted")
    await expect(auth.privacy.revokeConsent(user.id, "privacy")).rejects.toMatchObject({
      code: "AUTH_CONSENT_MANDATORY",
    })
    const optional = await auth.privacy.acceptConsent(user.id, {
      documentId: document.id,
      purpose: "marketing",
      accepted: true,
    })
    await auth.privacy.revokeConsent(user.id, "marketing")
    expect((await auth.adapter.consents.findById(optional.id))?.decision).toBe("revoked")

    const audit = await auth.privacy.auditEvents({actorId: user.id})
    expect(audit.items.some(event => event.type === "privacy.consent.accepted")).toBe(true)
  })

  it("generates a signed export and executes a deletion after the grace period", async () => {
    const user = await auth.identity.signUp({email: "gdpr@example.com", password: "Password1"})
    const request = await auth.privacy.requestExport(user.id)
    expect(request.downloadToken).toBeTruthy()
    const download = await auth.privacy.downloadExport(request.downloadToken!)
    expect((download.document as any).data.user.email).toBe("gdpr@example.com")

    const deletion = await auth.privacy.requestDeletion(user.id)
    const cancelled = await auth.privacy.cancelRequest(user.id, deletion.id)
    expect(cancelled.status).toBe("cancelled")
    const deletionAgain = await auth.privacy.requestDeletion(user.id)
    const executed = await auth.privacy.executeDeletion(deletionAgain.id, {force: true})
    expect(executed.status).toBe("completed")
    const deleted = await auth.adapter.users.findById(user.id)
    expect(deleted?.status).toBe("deleted")
    expect(deleted?.email).not.toBe("gdpr@example.com")
    const sessions = await auth.adapter.sessions.findMany({userId: user.id, status: "active"})
    expect(sessions.length).toBe(0)
  })
})
