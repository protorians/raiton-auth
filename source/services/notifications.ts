import crypto from "node:crypto"
import {QueueManager} from "raiton/core"
import type {AuthInvitation, AuthOrganization, AuthSecurityNotification, AuthUser, OtpChannel} from "../types.ts"
import {AuthError, AUTH_ERRORS} from "../errors.ts"
import {iso, type ServiceDependencies} from "./support.ts"
import {AUTH_EVENTS} from "../events.ts"
import {randomId} from "../utils/crypto.ts"

export interface OtpProvider {
  name: string
  send(input: {contact: string; channel: OtpChannel; code: string; purpose?: string}): Promise<void>
}

export interface NotificationProvider {
  name: string
  send(input: {recipient: string; type: string; title: string; content: string; channel: "email" | "sms" | "application"}): Promise<void>
}

const otpProviders = new Map<string, OtpProvider>()
const notificationProviders = new Map<string, NotificationProvider>()

export function registerOtpProvider(provider: OtpProvider): void {
  otpProviders.set(provider.name, provider)
}

export function registerNotificationProvider(provider: NotificationProvider): void {
  notificationProviders.set(provider.name, provider)
}

export function clearNotificationProviders(): void {
  otpProviders.clear()
  notificationProviders.clear()
}

export function getOtpProvider(name?: string): OtpProvider | undefined {
  if (name) return otpProviders.get(name)
  return [...otpProviders.values()][0]
}

export function getNotificationProvider(name?: string): NotificationProvider | undefined {
  if (name) return notificationProviders.get(name)
  return [...notificationProviders.values()][0]
}

function encryptionKey(pepper: string): Buffer {
  return crypto.createHash("sha256").update(pepper).digest()
}

export function encryptOtpCode(code: string, pepper: string): string {
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey(pepper), iv)
  const encrypted = Buffer.concat([cipher.update(Buffer.from(code)), cipher.final()])
  return [iv.toString("base64url"), cipher.getAuthTag().toString("base64url"), encrypted.toString("base64url")].join(".")
}

export function decryptOtpCode(payload: string, pepper: string): string {
  const [iv, tag, data] = payload.split(".")
  const decipher = crypto.createDecipheriv("aes-256-gcm", encryptionKey(pepper), Buffer.from(iv, "base64url"))
  decipher.setAuthTag(Buffer.from(tag, "base64url"))
  return Buffer.concat([
    decipher.update(Buffer.from(data, "base64url")),
    decipher.final(),
  ]).toString("utf8")
}

export class NotificationService {
  constructor(private readonly deps: ServiceDependencies) {}

  private get adapter() {
    return this.deps.adapter
  }

  private async queueEnabled(): Promise<boolean> {
    try {
      await QueueManager.current.configureFromProject()
      return QueueManager.current.enabled
    } catch {
      return false
    }
  }

  async security(user: AuthUser, type: string, ctx: Record<string, any> = {}): Promise<AuthSecurityNotification | null> {
    if (!this.deps.config.notifications.securityTypes.includes(type)) return null
    const notification = await this.adapter.securityNotifications.create({
      recipientId: user.id,
      type,
      title: this.titleFor(type),
      content: this.contentFor(type),
      channel: "application",
      status: "pending",
      sentAt: null,
      readAt: null,
    })

    if (await this.queueEnabled()) {
      const queue = QueueManager.current.service(this.deps.config.notifications.queue ?? "auth-notifications")
      await queue.add("security-notification", {
        notificationId: notification.id,
        type,
        tenantId: ctx.tenantId ?? null,
      }, {
        jobId: `security:${notification.id}`,
        deduplicationId: `security:${user.id}:${type}:${Math.floor(this.deps.now() / 60_000)}`,
        attempts: 3,
      })
      return notification
    }

    if (this.deps.config.notifications.fallback === "error") {
      await this.adapter.securityNotifications.update(notification.id, {status: "failed"})
      throw new AuthError(AUTH_ERRORS.QUEUE_UNAVAILABLE, {
        queue: this.deps.config.notifications.queue,
        hint: "Activez bull.enabled ou choisissez notifications.fallback = 'sync'.",
      })
    }

    const provider = getNotificationProvider()
    if (provider) {
      try {
        await provider.send({
          recipient: user.email ?? user.username ?? user.id,
          type,
          title: notification.title,
          content: notification.content,
          channel: "application",
        })
      } catch (error) {
        await this.adapter.securityNotifications.update(notification.id, {status: "failed"})
        throw error
      }
    }
    const updated = await this.adapter.securityNotifications.update(notification.id, {
      status: "sent",
      sentAt: iso(this.deps.now()),
    })
    await this.deps.events.publish(AUTH_EVENTS.SecurityNotificationSent, {
      notificationId: notification.id,
      recipientId: user.id,
      type,
      channel: "application",
    }, {actorId: user.id, tenantId: ctx.tenantId, correlationId: ctx.requestId})
    return updated
  }

  async otp(contact: string, channel: OtpChannel, code: string, purpose: string | undefined, ctx: Record<string, any> = {}): Promise<void> {
    if (!this.deps.config.otp.provider) {
      throw new AuthError(AUTH_ERRORS.OTP_PROVIDER_MISSING, {
        hint: "Configurez otp.provider et enregistrez un fournisseur OTP.",
      })
    }
    const provider = getOtpProvider()
    if (!provider) throw new AuthError(AUTH_ERRORS.OTP_PROVIDER_MISSING)

    if (await this.queueEnabled()) {
      const pepper = process.env[this.deps.config.secrets.mfaPepperEnv] ?? "raiton-auth-otp"
      const queue = QueueManager.current.service("auth-notifications")
      await queue.add("otp-delivery", {
        contact,
        channel,
        purpose: purpose ?? null,
        codeEncrypted: encryptOtpCode(code, pepper),
      }, {
        jobId: `otp:${crypto.createHash("sha256").update(`${contact}:${channel}:${Math.floor(this.deps.now() / 1000)}`).digest("hex").slice(0, 16)}`,
        attempts: 3,
      })
      return
    }

    if (this.deps.config.notifications.fallback === "error") {
      throw new AuthError(AUTH_ERRORS.QUEUE_UNAVAILABLE, {queue: "auth-notifications"})
    }
    await provider.send({contact, channel, code, purpose})
  }

  async invitation(organization: AuthOrganization, invitation: AuthInvitation, token: string, ctx: Record<string, any> = {}): Promise<void> {
    if (await this.queueEnabled()) {
      const queue = QueueManager.current.service(this.deps.config.notifications.queue ?? "auth-notifications")
      await queue.add("invitation", {
        invitationId: invitation.id,
        organizationId: organization.id,
        target: invitation.targetIdentifier,
        // Never put the invitation token in a job payload: the worker reloads
        // it from the auditable invitation record.
      }, {
        jobId: `invitation:${invitation.id}:${invitation.updatedAt}`,
        attempts: 3,
      })
      void token
      return
    }
    const provider = getNotificationProvider()
    if (provider) {
      await provider.send({
        recipient: invitation.targetIdentifier,
        type: "invitation",
        title: `Invitation à ${organization.name}`,
        content: `Vous êtes invité à rejoindre ${organization.name}.`,
        channel: "email",
      })
    }
  }

  private titleFor(type: string): string {
    const titles: Record<string, string> = {
      "password.changed": "Mot de passe modifié",
      "pin.changed": "Code PIN modifié",
      "device.new": "Nouvel appareil connecté",
      "account.locked": "Compte temporairement verrouillé",
      "api-key.created": "Clé API créée",
      "api-key.revoked": "Clé API révoquée",
      "organization.changed": "Organisation changée",
      "consent.accepted": "Consentement enregistré",
      "consent.revoked": "Consentement retiré",
      "export.ready": "Export disponible",
      "deletion.scheduled": "Suppression planifiée",
      "deletion.executed": "Suppression exécutée",
    }
    return titles[type] ?? "Notification de sécurité"
  }

  private contentFor(type: string): string {
    return `Une action de sécurité (${type}) a été effectuée sur votre compte. Si vous n'êtes pas à l'origine de cette action, contactez immédiatement le support.`
  }

  async markSent(notificationId: string): Promise<void> {
    const notification = await this.adapter.securityNotifications.findById(notificationId)
    if (!notification) return
    await this.adapter.securityNotifications.update(notification.id, {
      status: "sent",
      sentAt: iso(this.deps.now()),
    })
    const provider = getNotificationProvider()
    if (provider) {
      const user = await this.adapter.users.findById(notification.recipientId)
      await provider.send({
        recipient: user?.email ?? notification.recipientId,
        type: notification.type,
        title: notification.title,
        content: notification.content,
        channel: notification.channel === "application" ? "application" : notification.channel,
      })
    }
    await this.deps.events.publish(AUTH_EVENTS.SecurityNotificationSent, {
      notificationId: notification.id,
      recipientId: notification.recipientId,
      type: notification.type,
      channel: notification.channel,
    }, {actorId: notification.recipientId})
  }

  async list(userId: string): Promise<AuthSecurityNotification[]> {
    return this.adapter.securityNotifications.findMany(
      {recipientId: userId},
      {orderBy: "createdAt", order: "desc"},
    )
  }
}
