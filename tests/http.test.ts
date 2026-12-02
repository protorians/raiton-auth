import "reflect-metadata"
import {beforeEach, describe, expect, it} from "bun:test"
import {Application, AuthManager, compileController} from "raiton/core"
import {createJwtStrategy} from "raiton/auth"
import {kernel} from "./helpers.ts"
import {AuthController} from "../source/controllers/auth.controller.ts"
import {OrganizationController} from "../source/controllers/organization.controller.ts"
import {AuthRuntime} from "../source/kernel.ts"

class MockReply {
  statusCode = 200
  headers = new Headers()
  body: any
  status(code: number) { this.statusCode = code; return this }
  header(name: string, value: string) { this.headers.set(name, value); return this }
  send(body: any) { this.body = body; return this }
}

async function request(app: Application, method: string, url: string, options: {token?: string; tenant?: string; body?: any} = {}) {
  const reply = new MockReply()
  const headers = new Headers()
  if (options.token) headers.set("authorization", `Bearer ${options.token}`)
  if (options.tenant) headers.set("x-organization-id", options.tenant)
  if (options.body) headers.set("content-type", "application/json")
  await app.handle({method, url, headers, body: options.body}, reply as any)
  return reply
}

function appWithControllers() {
  const app = new Application({prefix: "/api"})
  compileController(AuthController, app)
  compileController(OrganizationController, app)
  return app
}

describe("HTTP surfaces", () => {
  beforeEach(() => {
    const auth = kernel()
    AuthManager.current.reset()
    AuthManager.current.configure({
      enabled: true,
      defaultStrategy: "jwt",
      challenge: "bearer",
      strategies: {},
    })
    AuthManager.current.register(createJwtStrategy("jwt", {
      type: "jwt",
      verify: async (token: string) => auth.identity.verifyAccessToken(token),
    }))
    AuthRuntime.use(auth)
  })

  it("serves the public health route without a token", async () => {
    const response = await request(appWithControllers(), "GET", "/api/auth/health")
    expect(response.statusCode).toBe(200)
    expect(response.body.status).toBeDefined()
  })

  it("refuses an anonymous protected route with the Raiton challenge", async () => {
    const response = await request(appWithControllers(), "GET", "/api/auth/me")
    expect(response.statusCode).toBe(401)
    expect(response.body.code).toBe("UNAUTHENTICATED")
    expect(response.headers.get("www-authenticate")).toContain("Bearer")
  })

  it("returns the current principal and verifies the tenant guard", async () => {
    const auth = AuthRuntime.require()
    await auth.identity.signUp({email: "http@example.com", password: "Password1"})
    const session = await auth.identity.signIn({identifier: "http@example.com", password: "Password1"})
    const organizationId = session.organizations![0].id

    const me = await request(appWithControllers(), "GET", "/api/auth/me", {token: session.accessToken})
    expect(me.statusCode).toBe(200)
    expect(me.body.email).toBe("http@example.com")

    const organization = await request(appWithControllers(), "GET", "/api/organizations/current", {
      token: session.accessToken,
      tenant: organizationId,
    })
    expect(organization.statusCode).toBe(200)
    expect(organization.body.id).toBe(organizationId)

    const other = await request(appWithControllers(), "GET", "/api/organizations/current", {
      token: session.accessToken,
      tenant: "00000000-0000-4000-8000-000000000000",
    })
    expect(other.statusCode).toBe(403)
    expect(other.body.code).toBe("AUTH_TENANT_FORBIDDEN")
  })
})
