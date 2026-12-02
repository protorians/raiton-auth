import "reflect-metadata"
import {beforeEach, describe, expect, it} from "bun:test"
import {AuthManager, Application, PluginScope, RaitonConfig} from "raiton/core"
import {AuthPlugin, authHealth} from "../source/plugin.ts"
import {registerAuthVerifiers} from "../source/verifiers.ts"
import {AuthRuntime} from "../source/kernel.ts"
import {MemoryAuthAdapter} from "../source/adapters/memory.ts"
import {createAuthKernel} from "../source/kernel.ts"

process.env.AUTH_ACCESS_TOKEN_SECRET = "test-access-secret-at-least-32-characters"
process.env.AUTH_MFA_PEPPER = "test-mfa-pepper"
process.env.AUTH_EXPORT_SECRET = "test-export-secret"

beforeEach(() => {
  AuthManager.reset()
  AuthRuntime.reset()
  RaitonConfig.reset()
})

describe("AuthPlugin", () => {
  it("configures the runtime, exposes verifiers and a health report", async () => {
    RaitonConfig.current.set("auth", {
      enabled: true,
      defaultStrategy: "jwt",
      strategies: {},
      session: {enabled: false},
      module: {
        mode: "single",
        capabilities: ["002"],
        notifications: {fallback: "sync"},
      },
    } as any)
    AuthRuntime.configure({mode: "single", capabilities: ["002"], notifications: {fallback: "sync"}}, {
      adapter: new MemoryAuthAdapter(),
      validateSecrets: false,
    })
    const scope = new PluginScope()
    await new AuthPlugin().setup(scope)
    expect(AuthRuntime.current?.config.capabilities).toContain("identity")
    expect(Application.container.getValue("auth.jwt.verify")).toBeTruthy()
    const health = await authHealth(AuthRuntime.current)
    expect(health.adapter).toBe("memory")
    expect(health.checks.some(check => check.name.startsWith("secret:"))).toBe(true)
  })

  it("registers the three Raiton verifiers on a kernel", () => {
    const auth = createAuthKernel({capabilities: ["002"]}, {
      adapter: new MemoryAuthAdapter(),
      validateSecrets: false,
    })
    const tokens = registerAuthVerifiers(auth)
    expect(Application.container.getValue(tokens.local)).toBeTruthy()
    expect(Application.container.getValue(tokens.jwt)).toBeTruthy()
    expect(Application.container.getValue(tokens.apiKey)).toBeTruthy()
  })
})
