import "reflect-metadata"
import {Every, Hookable, Scheduler} from "raiton/framework"
import {Processor, QUEUE_PROCESSOR_METADATA} from "raiton/queues"
import type {ProcessorMetadataInterface} from "raiton/types"
import {AuthRuntime} from "./kernel.ts"
import {
  decryptOtpCode,
  getNotificationProvider,
  getOtpProvider,
} from "./services/notifications.ts"
import type {OtpChannel} from "./types.ts"

/**
 * Raiton `6.19.0-beta.39` applique `@Process` sur le prototype de la classe.
 * Au moment du décorateur de méthode, `target.prototype` est `undefined` et
 * `Reflect.defineMetadata` échoue. Ce décorateur respecte le même contrat de
 * métadonnées mais écrit aussi sur le constructeur, que `@Processor` réutilise
 * ensuite pour publier le processeur dans `QueueRegistry`.
 */
function Process(name: string) {
  return (target: any, propertyKey: string): void => {
    const construct = target.constructor
    let metadata = Reflect.getMetadata(QUEUE_PROCESSOR_METADATA, construct) as ProcessorMetadataInterface | undefined
    if (!metadata) {
      metadata = {name: construct.name, queue: "default", processes: [], events: []}
      Reflect.defineMetadata(QUEUE_PROCESSOR_METADATA, metadata, construct)
      Reflect.defineMetadata(QUEUE_PROCESSOR_METADATA, metadata, target)
    }
    metadata.processes.push({name, propertyKey, options: {}})
  }
}

@Hookable()
@Scheduler({name: "raiton-auth-maintenance"})
export class AuthMaintenanceScheduler {
  @Every("15m", {name: "auth:privacy-deletions"})
  async processDeletions(): Promise<void> {
    const auth = AuthRuntime.current
    if (!auth || !auth.config.capabilities.includes("privacy")) return
    await auth.privacy.processDueDeletions()
  }

  @Every("1h", {name: "auth:retention"})
  async purgeRetention(): Promise<void> {
    const auth = AuthRuntime.current
    if (!auth || !auth.config.capabilities.includes("privacy")) return
    await auth.privacy.purgeRetention()
  }

  @Every("1h", {name: "auth:expired-sessions"})
  async purgeSessions(): Promise<void> {
    const auth = AuthRuntime.current
    if (!auth || !auth.config.capabilities.includes("identity")) return
    const now = Date.now()
    for (const session of await auth.adapter.sessions.findMany()) {
      if (Date.parse(session.expiresAt) <= now && session.status === "active") {
        await auth.adapter.sessions.update(session.id, {status: "expired"})
      }
    }
    for (const token of await auth.adapter.refreshTokens.findMany()) {
      if (Date.parse(token.expiresAt) <= now && token.status === "active") {
        await auth.adapter.refreshTokens.update(token.id, {status: "revoked", revokedAt: new Date(now).toISOString()})
      }
    }
  }
}

@Hookable()
@Processor("auth-notifications", {concurrency: 5, timeoutMs: 30_000})
export class AuthNotificationProcessor {
  @Process("security-notification")
  async security(job: any): Promise<void> {
    const auth = AuthRuntime.require()
    await auth.notifications.markSent(job.data.notificationId)
  }

  @Process("otp-delivery")
  async otp(job: any): Promise<void> {
    const auth = AuthRuntime.require()
    const provider = getOtpProvider()
    if (!provider) throw new Error("Aucun fournisseur OTP n'est configuré.")
    const pepper = process.env[auth.config.secrets.mfaPepperEnv] ?? "raiton-auth-otp"
    const code = decryptOtpCode(job.data.codeEncrypted, pepper)
    await provider.send({
      contact: job.data.contact,
      channel: job.data.channel as OtpChannel,
      code,
      purpose: job.data.purpose ?? undefined,
    })
  }

  @Process("invitation")
  async invitation(job: any): Promise<void> {
    const auth = AuthRuntime.require()
    const provider = getNotificationProvider()
    if (!provider) return
    const organization = await auth.adapter.organizations.findById(job.data.organizationId)
    if (!organization) return
    await provider.send({
      recipient: job.data.target,
      type: "invitation",
      title: `Invitation à ${organization.name}`,
      content: `Vous êtes invité à rejoindre ${organization.name}.`,
      channel: "email",
    })
  }
}

@Hookable()
@Processor("auth-privacy", {concurrency: 1, timeoutMs: 60_000})
export class AuthPrivacyProcessor {
  @Process("privacy-export")
  async export(job: any): Promise<void> {
    const auth = AuthRuntime.require()
    await auth.privacy.executeExport(job.data.requestId)
  }

  @Process("privacy-deletion")
  async deletion(job: any): Promise<void> {
    const auth = AuthRuntime.require()
    await auth.privacy.executeDeletion(job.data.requestId, {force: false})
  }
}
