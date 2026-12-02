import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import {createEventHarness} from "raiton/events"
import type {EventHarnessInterface} from "raiton/types"
import {EventSubscriber, OnEvent} from "raiton/framework"
import {kernel} from "./helpers.ts"
import {AuthSessionOpened, AuthUserCreated} from "../source/events.ts"

let harness: EventHarnessInterface | undefined
const received: any[] = []

@EventSubscriber({name: "raiton-auth-test-subscriber"})
class TestSubscriber {
  @OnEvent(AuthUserCreated)
  created(event: any) { received.push(event) }

  @OnEvent(AuthSessionOpened)
  opened(event: any) { received.push(event) }
}

afterEach(async () => {
  await harness?.stop()
  received.length = 0
})

describe("Raiton event integration", () => {
  it("publishes identity and session events with correlation and no secret", async () => {
    const auth = kernel()
    harness = createEventHarness({subscribers: [TestSubscriber]})
    await harness.reset()

    await auth.identity.signUp({email: "events@example.com", password: "Password1"})
    const session = await auth.identity.signIn({identifier: "events@example.com", password: "Password1"})
    await harness.drain()

    const created = received.find(event => event.name === "auth.user.created")
    expect(created).toBeTruthy()
    expect(created.payload).toMatchObject({userId: session.user!.id})
    expect(JSON.stringify(created.payload)).not.toContain("Password1")

    const opened = received.find(event => event.name === "auth.session.opened")
    expect(opened).toBeTruthy()
    expect(opened.payload).toMatchObject({sessionId: session.sessionId})
    expect(JSON.stringify(opened.payload)).not.toContain(session.refreshToken!)
  })
})
