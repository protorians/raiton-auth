import "reflect-metadata"
import {beforeEach, describe, expect, it} from "bun:test"
import {CommandBus, QueryBus} from "raiton/core"
import {CqrsPipeline} from "raiton/core/cqrs/pipeline"
import {idempotencyMiddleware, MemoryIdempotencyStore} from "raiton/cqrs"
import {kernel} from "./helpers.ts"
import type {AuthKernel} from "../source/kernel.ts"
import {
  SignUpCommand,
  SignInCommand,
  GetProfileQuery,
  SetPreferenceCommand,
  ResolveSettingQuery,
  ListSessionsQuery,
  RequestExportCommand,
} from "../source/cqrs/contracts.ts"
import "../source/cqrs/handlers.ts"

describe("CQRS handlers", () => {
  let auth: AuthKernel
  beforeEach(() => { auth = kernel() })

  it("runs identity, preference and privacy use cases through the Raiton buses", async () => {
    const created = await CommandBus.current.execute(SignUpCommand, {
      email: "cqrs@example.com",
      password: "Password1",
    })
    expect(created.email).toBe("cqrs@example.com")

    const session = await CommandBus.current.execute(SignInCommand, {
      identifier: "cqrs@example.com",
      password: "Password1",
    })
    expect(session.accessToken).toBeTruthy()

    const profile = await QueryBus.current.execute(GetProfileQuery, {userId: created.id})
    expect(profile.id).toBe(created.id)

    const preference = await CommandBus.current.execute(SetPreferenceCommand, {
      userId: created.id,
      key: "ui.locale",
      value: "en",
    })
    expect(preference.value).toBe("en")

    const resolved = await QueryBus.current.execute(ResolveSettingQuery, {
      userId: created.id,
      key: "ui.locale",
    })
    expect(resolved.value).toBe("en")

    const sessions = await QueryBus.current.execute(ListSessionsQuery, {userId: created.id})
    expect(sessions.length).toBe(1)
  })

  it("keeps export requests idempotent through the same handler", async () => {
    const created = await CommandBus.current.execute(SignUpCommand, {
      email: "idem@example.com",
      password: "Password1",
    })
    const first = await CommandBus.current.execute(RequestExportCommand, {
      userId: created.id,
      idempotencyKey: "export-key",
    })
    const second = await CommandBus.current.execute(RequestExportCommand, {
      userId: created.id,
      idempotencyKey: "export-key",
    })
    expect(second.id).toBe(first.id)
  })
})

describe("idempotency middleware", () => {
  it("rejects a duplicate command with a stable conflict", async () => {
    const pipeline = new CqrsPipeline()
    pipeline.use(idempotencyMiddleware(new MemoryIdempotencyStore()))
    const context: any = {
      idempotencyKey: "fixed",
      kind: "command",
      name: "x",
      version: 1,
      id: "1",
      principal: null,
      startedAt: Date.now(),
      metadata: {},
      depth: 1,
    }
    await pipeline.execute(context, async () => "ok")
    await expect(pipeline.execute({...context, id: "2"}, async () => "ok")).rejects.toMatchObject({
      code: "CQRS_IDEMPOTENCY_CONFLICT",
    })
  })
})
