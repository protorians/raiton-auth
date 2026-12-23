import "reflect-metadata"
import {Arg, GqlContext, GqlCurrentUser, Mutation, Query, Resolver} from "raiton/graphql"
import {Authenticate, Public} from "raiton/auth"
import {t} from "raiton/contracts"
import type {AuthPrincipal} from "raiton/types"
import {Hookable} from "raiton/framework"
import {AuthRuntime} from "../kernel.ts"
import {requestContext} from "../http/helpers.ts"

function auth() {
  return AuthRuntime.require()
}

function principalId(principal: AuthPrincipal | null): string {
  if (!principal) throw Object.assign(new Error("UNAUTHENTICATED"), {code: "UNAUTHENTICATED", status: 401})
  return principal.id
}

/**
 * Optional GraphQL surface. Every field delegates to the exact same use case
 * and guard as REST. The Raiton GraphQL plugin owns depth, complexity,
 * introspection and error extension mapping.
 */
@Hookable()
@Resolver("AuthQuery")
@Authenticate("jwt")
export class AuthGraphQLResolver {
  @Query("me", {result: t.any()})
  me(@GqlCurrentUser() principal: AuthPrincipal | null) {
    return auth().identity.getProfile(principalId(principal))
  }

  @Query("sessions", {result: t.array(t.any())})
  sessions(@GqlCurrentUser() principal: AuthPrincipal | null) {
    return auth().identity.listSessions(principalId(principal), principal?.sessionId)
  }

  @Query("organizations", {result: t.array(t.any())})
  organizations(@GqlCurrentUser() principal: AuthPrincipal | null) {
    return auth().organizations.listForUser(principalId(principal))
  }

  @Query("permissions", {result: t.any()})
  permissions(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("organizationId", t.optional(t.string())) organizationId?: string,
  ) {
    return auth().accessControl.effectivePermissions(principalId(principal), organizationId ?? null)
  }

  @Query("preferences", {result: t.array(t.any())})
  preferences(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("organizationId", t.optional(t.string())) organizationId?: string,
  ) {
    return auth().preferences.listUserPreferences(principalId(principal), organizationId ?? null)
  }

  @Query("consents", {result: t.array(t.any())})
  consents(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("tenantId", t.optional(t.string())) tenantId?: string,
  ) {
    return auth().privacy.consentStatus(principalId(principal), tenantId ?? null)
  }

  @Mutation("signUp", {result: t.any()})
  @Public()
  signUp(
    @Arg("email", t.string()) email: string,
    @Arg("password", t.string()) password: string,
    @GqlContext() context: any,
  ) {
    return auth().identity.signUp({email, password}, requestContext(context))
  }

  @Mutation("signIn", {result: t.any()})
  @Public()
  signIn(
    @Arg("identifier", t.string()) identifier: string,
    @Arg("password", t.string()) password: string,
    @GqlContext() context: any,
  ) {
    return auth().identity.signIn({identifier, password}, requestContext(context))
  }

  @Mutation("refreshSession", {result: t.any()})
  @Public()
  refresh(
    @Arg("refreshToken", t.string()) refreshToken: string,
    @GqlContext() context: any,
  ) {
    return auth().identity.refresh(refreshToken, requestContext(context))
  }

  @Mutation("setPreference", {result: t.any()})
  setPreference(
    @GqlCurrentUser() principal: AuthPrincipal | null,
    @Arg("key", t.string()) key: string,
    @Arg("value", t.any()) value: unknown,
    @GqlContext() context: any,
  ) {
    return auth().preferences.setUserPreference(principalId(principal), key, value, {
      deviceId: undefined,
      tenantId: principal?.attributes?.tenantId as string | undefined,
    }, requestContext(context))
  }
}
