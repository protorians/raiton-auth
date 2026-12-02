import crypto from "node:crypto"
import {Encryption} from "raiton/framework"
import {HashAlgoEnum} from "raiton/framework"
import type {AuthModuleConfig} from "../types.ts"

const ALGO_ENUM: Record<string, HashAlgoEnum> = {
  argon2id: HashAlgoEnum.ARGON2ID,
  bcrypt: HashAlgoEnum.BCRYPT,
  scrypt: HashAlgoEnum.SCRYPT,
}

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url")
}

export function randomId(): string {
  return crypto.randomUUID()
}

export function sha256(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex")
}

export function hmacSha256(secret: string, value: string): string {
  return crypto.createHmac("sha256", secret).update(value).digest("hex")
}

export function randomCode(length: number): string {
  const digits = "0123456789"
  let output = ""
  const bytes = crypto.randomBytes(length)
  for (let index = 0; index < length; index += 1) {
    output += digits[bytes[index] % digits.length]
  }
  return output
}

export function safeEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left)
  const rightBuffer = Buffer.from(right)
  if (leftBuffer.length !== rightBuffer.length) return false
  return crypto.timingSafeEqual(leftBuffer, rightBuffer)
}

export function base64UrlEncode(value: string | Buffer): string {
  const buffer = typeof value === "string" ? Buffer.from(value) : value
  return buffer.toString("base64url")
}

export function base64UrlDecode(value: string): Buffer {
  return Buffer.from(value, "base64url")
}

export function pkceChallenge(verifier: string): string {
  return base64UrlEncode(crypto.createHash("sha256").update(verifier).digest())
}

export function verifyPkce(verifier: string, challenge: string): boolean {
  return safeEqual(pkceChallenge(verifier), challenge)
}

export interface PasswordHasher {
  hash(value: string): Promise<string>
  verify(value: string, hash: string): Promise<boolean>
}

class FrameworkPasswordHasher implements PasswordHasher {
  private readonly encryption: Encryption

  constructor(algorithm: AuthModuleConfig["password"]["algorithm"]) {
    this.encryption = new Encryption(ALGO_ENUM[algorithm] ?? HashAlgoEnum.ARGON2ID)
  }

  async hash(value: string): Promise<string> {
    if (this.encryption.algo === HashAlgoEnum.SCRYPT) return scryptHash(value)
    return String(await this.encryption.make(value))
  }

  async verify(value: string, hash: string): Promise<boolean> {
    if (this.encryption.algo === HashAlgoEnum.SCRYPT) return scryptVerify(value, hash)
    return this.encryption.checkPassword(hash, value)
  }
}

function scryptHash(value: string): string {
  const salt = crypto.randomBytes(16)
  const derived = crypto.scryptSync(value, salt, 64)
  return `scrypt$${salt.toString("base64url")}$${derived.toString("base64url")}`
}

function scryptVerify(value: string, hash: string): boolean {
  const [algo, salt, derived] = hash.split("$")
  if (algo !== "scrypt" || !salt || !derived) return false
  const expected = Buffer.from(derived, "base64url")
  const actual = crypto.scryptSync(value, Buffer.from(salt, "base64url"), expected.length)
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual)
}

export function createPasswordHasher(config: AuthModuleConfig): PasswordHasher {
  return new FrameworkPasswordHasher(config.password.algorithm)
}

export function deviceFingerprint(userAgent?: string | null, deviceId?: string | null): string {
  return sha256(`${deviceId ?? ""}|${userAgent ?? ""}`)
}

// ---------------------------------------------------------------------------
// JWT (HS256) — the module issues tokens, Raiton verifies them through the
// verifier exposed in `source/verifiers.ts`. The format is intentionally small
// and dependency free.
// ---------------------------------------------------------------------------

export interface JwtClaims {
  sub: string
  sid?: string
  tid?: string
  roles?: string[]
  scopes?: string[]
  type?: "access" | "mfa" | "export" | "federation"
  iss?: string
  aud?: string | string[]
  iat?: number
  exp?: number
  nbf?: number
  jti?: string
  [key: string]: unknown
}

export function signJwt(claims: JwtClaims, secret: string, options: {expiresIn?: number; issuer?: string; audience?: string | string[]} = {}): string {
  const now = Math.floor(Date.now() / 1000)
  const header = {alg: "HS256", typ: "JWT"}
  const payload: JwtClaims = {
    iss: options.issuer,
    aud: options.audience,
    iat: now,
    ...claims,
    exp: claims.exp ?? (options.expiresIn ? now + options.expiresIn : undefined),
  }
  for (const key of Object.keys(payload)) {
    if (payload[key] === undefined) delete payload[key]
  }
  const encodedHeader = base64UrlEncode(JSON.stringify(header))
  const encodedPayload = base64UrlEncode(JSON.stringify(payload))
  const signature = crypto.createHmac("sha256", secret)
    .update(`${encodedHeader}.${encodedPayload}`)
    .digest()
  return `${encodedHeader}.${encodedPayload}.${base64UrlEncode(signature)}`
}

export function verifyJwt(token: string, secret: string, options: {issuer?: string; audience?: string | string[]; clockToleranceSec?: number} = {}): JwtClaims {
  const parts = token.split(".")
  if (parts.length !== 3) throw new Error("malformed")
  let header: any
  let claims: JwtClaims
  try {
    header = JSON.parse(base64UrlDecode(parts[0]).toString("utf8"))
    claims = JSON.parse(base64UrlDecode(parts[1]).toString("utf8"))
  } catch {
    throw new Error("malformed")
  }
  if (!header || header.alg !== "HS256") throw new Error("unsupported")
  const expected = crypto.createHmac("sha256", secret)
    .update(`${parts[0]}.${parts[1]}`)
    .digest()
  const actual = base64UrlDecode(parts[2])
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
    throw new Error("signature")
  }
  const now = Math.floor(Date.now() / 1000)
  const tolerance = options.clockToleranceSec ?? 0
  if (typeof claims.exp === "number" && now - tolerance >= claims.exp) throw new Error("expired")
  if (typeof claims.nbf === "number" && now + tolerance < claims.nbf) throw new Error("not-before")
  if (options.issuer && claims.iss !== options.issuer) throw new Error("issuer")
  if (options.audience) {
    const expectedAudience = Array.isArray(options.audience) ? options.audience : [options.audience]
    const actualAudience = Array.isArray(claims.aud) ? claims.aud : claims.aud ? [claims.aud] : []
    if (!expectedAudience.some(value => actualAudience.includes(value))) throw new Error("audience")
  }
  return claims
}

export function signValue(value: string, secret: string): string {
  return crypto.createHmac("sha256", secret).update(value).digest("base64url")
}

export function verifySignedValue(value: string, signature: string, secret: string): boolean {
  return safeEqual(signValue(value, secret), signature)
}

// ---------------------------------------------------------------------------
// TOTP (RFC 6238) — no external dependency.
// ---------------------------------------------------------------------------

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

export function base32Encode(buffer: Buffer): string {
  let bits = 0
  let value = 0
  let output = ""
  for (const byte of buffer) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31]
  return output
}

export function base32Decode(input: string): Buffer {
  const normalized = input.replace(/=+$/g, "").toUpperCase()
  let bits = 0
  let value = 0
  const output: number[] = []
  for (const character of normalized) {
    const index = BASE32_ALPHABET.indexOf(character)
    if (index < 0) continue
    value = (value << 5) | index
    bits += 5
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255)
      bits -= 8
    }
  }
  return Buffer.from(output)
}

export function generateTotpSecret(bytes = 20): string {
  return base32Encode(crypto.randomBytes(bytes))
}

export function totpCode(secret: string, time = Date.now(), stepSeconds = 30, digits = 6): string {
  const counter = Math.floor(time / 1000 / stepSeconds)
  const buffer = Buffer.alloc(8)
  buffer.writeBigUInt64BE(BigInt(counter))
  const hmac = crypto.createHmac("sha1", base32Decode(secret)).update(buffer).digest()
  const offset = hmac[hmac.length - 1] & 0x0f
  const binary = ((hmac[offset] & 0x7f) << 24)
    | ((hmac[offset + 1] & 0xff) << 16)
    | ((hmac[offset + 2] & 0xff) << 8)
    | (hmac[offset + 3] & 0xff)
  return String(binary % 10 ** digits).padStart(digits, "0")
}

export function verifyTotp(secret: string, code: string, window = 1, time = Date.now(), stepSeconds = 30): boolean {
  const normalized = code.replace(/\s+/g, "")
  for (let offset = -window; offset <= window; offset += 1) {
    if (safeEqual(totpCode(secret, time + offset * stepSeconds * 1000, stepSeconds), normalized)) return true
  }
  return false
}

export function totpUri(secret: string, account: string, issuer: string): string {
  const label = encodeURIComponent(`${issuer}:${account}`)
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: "SHA1",
    digits: "6",
    period: "30",
  })
  return `otpauth://totp/${label}?${params.toString()}`
}

export function hashPin(value: string, pepper: string): string {
  return hmacSha256(pepper, value)
}

function encryptionKey(pepper: string): Buffer {
  return crypto.createHash("sha256").update(pepper).digest()
}

export function encryptSecret(value: string, pepper: string): string {
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey(pepper), iv)
  const encrypted = Buffer.concat([cipher.update(Buffer.from(value)), cipher.final()])
  return [iv.toString("base64url"), cipher.getAuthTag().toString("base64url"), encrypted.toString("base64url")].join(".")
}

export function decryptSecret(payload: string, pepper: string): string {
  const [iv, tag, data] = payload.split(".")
  if (!iv || !tag || !data) return payload
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", encryptionKey(pepper), Buffer.from(iv, "base64url"))
    decipher.setAuthTag(Buffer.from(tag, "base64url"))
    return Buffer.concat([
      decipher.update(Buffer.from(data, "base64url")),
      decipher.final(),
    ]).toString("utf8")
  } catch {
    return payload
  }
}
