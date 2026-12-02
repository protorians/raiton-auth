import "reflect-metadata"
import {beforeEach, describe, expect, it} from "bun:test"
import type {AuthKernel} from "../source/kernel.ts"
import {createAuthKernel} from "../source/kernel.ts"
import {MemoryAuthAdapter} from "../source/adapters/memory.ts"
import {kernel} from "./helpers.ts"

describe("identity and sessions", () => {
  let auth: AuthKernel

  beforeEach(() => {
    auth = kernel()
  })

  it("creates an account with a hashed password and signs in", async () => {
    const user = await auth.identity.signUp({
      email: "ada@example.com",
      password: "Password1",
      profile: {firstName: "Ada"},
    })
    expect(user.email).toBe("ada@example.com")
    const credential = await auth.adapter.credentials.findOne({userId: user.id, type: "password"})
    expect(credential?.secretHash).not.toBe("Password1")
    expect(credential?.secretHash.length).toBeGreaterThan(20)

    const result = await auth.identity.signIn({
      identifier: "ada@example.com",
      password: "Password1",
    })
    expect(result.accessToken).toBeTruthy()
    expect(result.refreshToken).toBeTruthy()
    expect(result.sessionId).toBeTruthy()

    const principal = await auth.identity.verifyAccessToken(result.accessToken!)
    expect(principal.id).toBe(user.id)
    expect(principal.strategy).toBe("jwt")
  })

  it("returns the same generic refusal for unknown accounts and wrong passwords", async () => {
    await auth.identity.signUp({email: "grace@example.com", password: "Password1"})
    const unknown = await auth.identity.signIn({identifier: "nobody@example.com", password: "Password1"}).catch(error => error)
    const wrong = await auth.identity.signIn({identifier: "grace@example.com", password: "Wrong1234"}).catch(error => error)
    expect(unknown.code).toBe("AUTH_INVALID_CREDENTIALS")
    expect(wrong.code).toBe("AUTH_INVALID_CREDENTIALS")
    expect(unknown.message).toBe(wrong.message)
  })

  it("rotates refresh tokens and detects reuse", async () => {
    await auth.identity.signUp({email: "linus@example.com", password: "Password1"})
    const first = await auth.identity.signIn({identifier: "linus@example.com", password: "Password1"})
    const refreshed = await auth.identity.refresh(first.refreshToken!)
    expect(refreshed.refreshToken).not.toBe(first.refreshToken)

    const reuse = await auth.identity.refresh(first.refreshToken!).catch(error => error)
    expect(reuse.code).toBe("AUTH_REFRESH_REUSED")
    const session = await auth.adapter.sessions.findById(first.sessionId!)
    expect(session?.status).toBe("revoked")
  })

  it("revokes a session and refuses its access token immediately", async () => {
    await auth.identity.signUp({email: "revoke@example.com", password: "Password1"})
    const result = await auth.identity.signIn({identifier: "revoke@example.com", password: "Password1"})
    await auth.identity.revokeSession(result.user!.id, result.sessionId!)
    const error = await auth.identity.verifyAccessToken(result.accessToken!).catch(error => error)
    expect(error.code).toBe("AUTH_SESSION_REVOKED")
  })

  it("changes the password, revokes other sessions and stores history", async () => {
    await auth.identity.signUp({email: "change@example.com", password: "Password1"})
    const first = await auth.identity.signIn({identifier: "change@example.com", password: "Password1"})
    const second = await auth.identity.signIn({identifier: "change@example.com", password: "Password1"})
    await auth.identity.changePassword(first.user!.id, "Password1", "NewPassword2", first.sessionId!)
    const old = await auth.identity.verifyAccessToken(second.accessToken!).catch(error => error)
    expect(old.code).toBe("AUTH_SESSION_REVOKED")
    const current = await auth.identity.verifyAccessToken(first.accessToken!).catch(error => error)
    expect(current.id).toBe(first.user!.id)
    const history = await auth.adapter.credentialHistory.findMany({credentialId: (await auth.adapter.credentials.findOne({userId: first.user!.id, type: "password"}))!.id})
    expect(history.length).toBe(1)
  })

  it("stores a hashed PIN and locks after repeated failures", async () => {
    const user = await auth.identity.signUp({email: "pin@example.com", password: "Password1"})
    await auth.identity.setPin(user.id, "4821")
    const credential = await auth.adapter.credentials.findOne({userId: user.id, type: "pin"})
    expect(credential?.secretHash).not.toBe("4821")
    await expect(auth.identity.verifyPin(user.id, "4821")).resolves.toBe(true)
    for (let index = 0; index < 4; index += 1) {
      await auth.identity.verifyPin(user.id, "0000").catch(() => undefined)
    }
    const locked = await auth.identity.verifyPin(user.id, "0000").catch(error => error)
    expect(locked.code).toBe("AUTH_PIN_LOCKED")
  })
})

describe("configuration and capabilities", () => {
  it("rejects missing capability dependencies", () => {
    expect(() => kernel({capabilities: ["004"]})).toThrow()
  })

  it("fails closed when the adapter misses a capability", () => {
    const adapter = new MemoryAuthAdapter()
    ;(adapter.capabilities as string[]).splice(0, adapter.capabilities.length, "foundation", "identity")
    expect(() => createAuthKernel({
      capabilities: ["organizations"],
    }, {adapter, validateSecrets: false})).toThrow()
  })
})
