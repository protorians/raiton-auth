import type {AuthAdapter, AuthModuleConfig, AuthModuleConfigInput} from "./types.ts"
import {normalizeCapability, resolveAuthConfig, resolveCapabilities, validateSecrets} from "./config.ts"
import {MemoryAuthAdapter} from "./adapters/memory.ts"
import {createDependencies, type ServiceDependencies} from "./services/support.ts"
import {IdentityService} from "./services/identity.ts"
import {OrganizationService} from "./services/organization.ts"
import {AccessControlService} from "./services/access-control.ts"
import {PreferencesService} from "./services/preferences.ts"
import {FederationService} from "./services/federation.ts"
import {PrivacyService} from "./services/privacy.ts"
import {NotificationService} from "./services/notifications.ts"
import {AuthError, AUTH_ERRORS} from "./errors.ts"

export interface AuthKernelOptions {
  adapter?: AuthAdapter
  now?: () => number
  validateSecrets?: boolean
}

export class AuthKernel {
  readonly config: AuthModuleConfig
  readonly adapter: AuthAdapter
  readonly deps: ServiceDependencies
  readonly identity: IdentityService
  readonly organizations: OrganizationService
  readonly accessControl: AccessControlService
  readonly preferences: PreferencesService
  readonly federation: FederationService
  readonly privacy: PrivacyService
  readonly notifications: NotificationService

  constructor(config: AuthModuleConfig, adapter: AuthAdapter, now = () => Date.now()) {
    // Accept fully-resolved configs produced before canonical names existed.
    this.config = {...config, capabilities: resolveCapabilities(config.capabilities)}
    this.adapter = adapter
    this.deps = createDependencies(config, adapter, now)
    this.notifications = new NotificationService(this.deps)
    this.accessControl = new AccessControlService(this.deps)
    this.identity = new IdentityService(this.deps)
    this.organizations = new OrganizationService(this.deps)
    this.preferences = new PreferencesService(this.deps)
    this.federation = new FederationService(this.deps)
    this.privacy = new PrivacyService(this.deps)

    this.identity.organizations = this.organizations
    this.identity.accessControl = this.accessControl
    this.identity.notifications = this.notifications
    this.organizations.accessControl = this.accessControl
    this.organizations.notifications = this.notifications
    this.preferences.accessControl = this.accessControl
    this.preferences.organizations = this.organizations
    this.federation.identity = this.identity
    this.federation.notifications = this.notifications
    this.federation.accessControl = this.accessControl
    this.privacy.identity = this.identity
    this.privacy.preferences = this.preferences
    this.privacy.organizations = this.organizations
    this.privacy.notifications = this.notifications
  }

  validate(options: {secrets?: boolean} = {}): this {
    const supported = this.adapter.capabilities.map(capability => normalizeCapability(capability))
    for (const capability of this.config.capabilities) {
      if (capability === "foundation") continue
      if (!supported.includes(capability)) {
        throw new AuthError(AUTH_ERRORS.ADAPTER_INCOMPLETE, {
          capability,
          supported: this.adapter.capabilities,
          adapter: this.adapter.name,
        })
      }
    }
    if (this.adapter.isolation !== this.config.isolation) {
      throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {
        field: "isolation",
        configured: this.config.isolation,
        adapter: this.adapter.isolation,
      })
    }
    if (options.secrets !== false) validateSecrets(this.config)
    return this
  }

  async seedDefaults(): Promise<void> {
    if (this.config.capabilities.includes("federation") && this.config.oauth.enabled) {
      await this.federation.seedOAuthScopes()
    }
    for (const policy of this.config.privacy.retention) {
      const existing = await this.adapter.retentionPolicies.findOne({category: policy.category, tenantId: null})
      if (!existing) {
        await this.adapter.retentionPolicies.create({
          category: policy.category,
          durationDays: policy.days,
          legalBasis: policy.legalBasis ?? null,
          status: "active",
          tenantId: null,
        })
      }
    }
  }
}

export function createAuthKernel(input: AuthModuleConfigInput | AuthModuleConfig = {}, options: AuthKernelOptions = {}): AuthKernel {
  const isResolved = (value: any): value is AuthModuleConfig => Boolean(value && value.password && value.session && value.secrets)
  const config = isResolved(input) ? input : resolveAuthConfig(input)
  const adapter = options.adapter ?? new MemoryAuthAdapter()
  return new AuthKernel(config, adapter, options.now).validate({secrets: options.validateSecrets})
}

/**
 * Process-wide runtime consumed by CQRS handlers, queue processors and the
 * CLI. The plugin installs it once; handlers never create a second kernel.
 */
export class AuthRuntime {
  private static _instance: AuthKernel | null = null

  static get current(): AuthKernel | null {
    return this._instance
  }

  static configure(input: AuthModuleConfigInput | AuthModuleConfig, options: AuthKernelOptions = {}): AuthKernel {
    const kernel = createAuthKernel(input, options)
    this._instance = kernel
    return kernel
  }

  static use(kernel: AuthKernel): AuthKernel {
    this._instance = kernel
    return kernel
  }

  static require(): AuthKernel {
    if (!this._instance) {
      throw new AuthError(AUTH_ERRORS.ADAPTER_MISSING, {
        hint: "Montez AuthPlugin ou appelez AuthRuntime.configure() avant d'utiliser @raiton/auth.",
      })
    }
    return this._instance
  }

  static reset(): void {
    this._instance = null
  }
}
