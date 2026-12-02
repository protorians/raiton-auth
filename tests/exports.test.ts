import "reflect-metadata"
import {describe, expect, it} from "bun:test"
import {QUEUE_PROCESSOR_METADATA} from "raiton/queues"
import type {ProcessorMetadataInterface} from "raiton/types"
import {
  AuthMaintenanceScheduler,
  AuthNotificationProcessor,
  AuthPrivacyProcessor,
} from "../source/index.ts"

function processNames(processor: any): string[] {
  const metadata = Reflect.getMetadata(QUEUE_PROCESSOR_METADATA, processor) as ProcessorMetadataInterface | undefined
  return metadata?.processes.map(process => process.name) ?? []
}

describe("public package surface", () => {
  it("imports the index without breaking queue decorators", () => {
    expect(AuthMaintenanceScheduler).toBeDefined()
    expect(processNames(AuthNotificationProcessor)).toEqual(expect.arrayContaining([
      "security-notification",
      "otp-delivery",
      "invitation",
    ]))
    expect(processNames(AuthPrivacyProcessor)).toEqual(expect.arrayContaining([
      "privacy-export",
      "privacy-deletion",
    ]))
  })
})
