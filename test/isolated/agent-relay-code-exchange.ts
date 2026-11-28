import { afterAll, expect, test } from "bun:test"
import crypto from "node:crypto"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { checkoutReloadPrefix, unpackedExtensionId } from "../../src/agent-relay/protocol"
import { installChrome, settle } from "../chrome-stub"

// The extension's side of pairing (agent-relay.ts, pairing.ts) against a scripted relay matching the Rust relay's
// pairing protocol (`mybrowser-pairing-v3`). Run by ../isolated.test.ts in a process of its own.

const CONTEXT = "mybrowser-pairing-v3"
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
type HandshakeTranscript = { port: number; extensionNonce: string; relayNonce: string; extensionKey: string; relayKey: string }

const tokens = new Map<string, string>()
let pendingKeys: string[] = []
const legacyPairingCodePath = (dir: string) => path.join(dir, "extension-pairing")
const browserToken = (key: string, _dir: string) => tokens.get(key)
const pendingPairingCodeKeys = (_dir: string) => [...pendingKeys]
const consumePairingCode = (codeKey: string, _dir: string) => {
  pendingKeys = pendingKeys.filter((k) => k !== codeKey)
}
const issueBrowserToken = (key: string, _dir: string, _now?: number, explicit?: string) => {
  const token = explicit ?? crypto.randomBytes(32).toString("base64url")
  tokens.set(key, token)
  return token
}
const pairingCodeKey = (code: string) => crypto.pbkdf2Sync(code, `${CONTEXT}|code`, 100_000, 32, "sha256").toString("hex")
const mintPairingCode = (_dir: string) => {
  const bytes = crypto.randomBytes(8)
  const code = Array.from(bytes, (b) => CROCKFORD[b & 31]!).join("")
  pendingKeys.push(pairingCodeKey(code))
  return code
}
const hmac = (key: string | Buffer, data: string | Buffer) => crypto.createHmac("sha256", key).update(data).digest()
const pairingProof = (token: string, role: "relay" | "extension", port: number, ownNonce: string, peerNonce: string) =>
  hmac(token, `${CONTEXT}|${role}|127.0.0.1:${port}/extension|${peerNonce}|${ownNonce}`).toString("base64url")
const ecdhExchange = (peerB64: string) => {
  const ecdh = crypto.createECDH("prime256v1")
  ecdh.generateKeys()
  return { publicKey: ecdh.getPublicKey().toString("base64url"), secret: ecdh.computeSecret(Buffer.from(peerB64, "base64url")) }
}
const pairingSessionKey = (material: string, secret: Buffer, t: HandshakeTranscript) =>
  hmac(material, Buffer.concat([Buffer.from(`${CONTEXT}|session|127.0.0.1:${t.port}/extension|${t.extensionNonce}|${t.relayNonce}|${t.extensionKey}|${t.relayKey}|`), secret]))
const sessionProof = (sessionKey: Buffer, role: "relay" | "extension") => hmac(sessionKey, `${CONTEXT}|proof|${role}`).toString("base64url")
const wrapToken = (sessionKey: Buffer, token: string) => {
  const mask = hmac(sessionKey, `${CONTEXT}|wrap`)
  const raw = Buffer.from(token, "base64url")
  return Buffer.from(raw.map((b, i) => b ^ mask[i]!)).toString("base64url")
}
const makeRelayAead = (token: string, port: number, extNonce: string, relayNonce: string) => {
  const ep = `127.0.0.1:${port}/extension`
  const txKey = hmac(token, `${CONTEXT}|aead|relay-to-extension|${ep}|${extNonce}|${relayNonce}`)
  const rxKey = hmac(token, `${CONTEXT}|aead|extension-to-relay|${ep}|${extNonce}|${relayNonce}`)
  let txSeq = 0n
  let rxSeq = 0n
  const nonce = (dir: number, seq: bigint) => {
    const out = Buffer.alloc(12)
    out[3] = dir
    out.writeBigUInt64BE(seq, 4)
    return out
  }
  const aad = (dir: number, seq: bigint) => {
    const out = Buffer.alloc(10)
    out[0] = 0x01
    out[1] = dir
    out.writeBigUInt64BE(seq, 2)
    return out
  }
  return {
    encrypt(msg: Message) {
      const seq = txSeq++
      const cipher = crypto.createCipheriv("aes-256-gcm", txKey, nonce(0x01, seq))
      cipher.setAAD(aad(0x01, seq))
      const ct = Buffer.concat([cipher.update(JSON.stringify(msg), "utf8"), cipher.final(), cipher.getAuthTag()])
      const header = Buffer.alloc(9)
      header[0] = 0x01
      header.writeBigUInt64BE(seq, 1)
      return new Uint8Array(Buffer.concat([header, ct]))
    },
    decrypt(frame: Uint8Array) {
      const buf = Buffer.from(frame.buffer, frame.byteOffset, frame.byteLength)
      if (buf[0] !== 0x01) throw new Error("bad version")
      const seq = buf.readBigUInt64BE(1)
      if (seq !== rxSeq) throw new Error(`seq mismatch: ${seq} !== ${rxSeq}`)
      const decipher = crypto.createDecipheriv("aes-256-gcm", rxKey, nonce(0x02, seq))
      decipher.setAAD(aad(0x02, seq))
      decipher.setAuthTag(buf.subarray(buf.length - 16))
      const plain = Buffer.concat([decipher.update(buf.subarray(9, buf.length - 16)), decipher.final()])
      rxSeq++
      return JSON.parse(plain.toString("utf8")) as Message
    },
  }
}

const stub = installChrome()
;(globalThis as { __MYBROWSER_BUILD__?: string }).__MYBROWSER_BUILD__ = "test"
const PORT = 19907
const ADDRESS = `127.0.0.1:${PORT}`
const root = fs.mkdtempSync(path.join(os.tmpdir(), "mybrowser-exchange-"))
afterAll(() => fs.rmSync(root, { recursive: true, force: true }))
type Message = { id?: number; method?: string; params?: Record<string, any> }

class ScriptedRelay {
  static readonly CONNECTING = 0
  static readonly OPEN = 1
  static readonly CLOSING = 2
  static readonly CLOSED = 3
  static readonly made: ScriptedRelay[] = []
  static protocol: { min: number; version: number } | undefined
  static refusal: string | undefined
  static enableAead = false
  readonly received: Message[] = []
  readonly encryptedReceived: Message[] = []
  binaryType = "blob"
  readyState = ScriptedRelay.CONNECTING
  onopen: ((event: unknown) => void) | null = null
  onmessage: ((event: { data: string | Uint8Array | ArrayBuffer }) => void) | null = null
  onclose: ((event: unknown) => void) | null = null
  paired = false
  closedCode: number | undefined
  aead: ReturnType<typeof makeRelayAead> | undefined
  private key = ""
  private nonces = { extension: "", relay: "" }
  private exchange: { secret: Buffer; transcript: HandshakeTranscript } | undefined
  private expected: string | undefined
  private issue: string | undefined
  private negotiatedToken: string | undefined
  private wantsAead = false
  constructor(readonly url: string) {
    ScriptedRelay.made.push(this)
    setTimeout(() => {
      this.readyState = ScriptedRelay.OPEN
      this.onopen?.({})
    }, 0)
  }
  send(data: string | Uint8Array) {
    if (data instanceof Uint8Array) {
      if (!this.aead) throw new Error("unexpected binary frame without AEAD")
      const decrypted = this.aead.decrypt(data)
      this.encryptedReceived.push(decrypted)
      this.received.push(decrypted)
      return
    }
    const message = JSON.parse(data) as Message
    this.received.push(message)
    if (message.method === "protocol" && ScriptedRelay.refusal) return this.close(4003, ScriptedRelay.refusal)
    const params = message.params ?? {}
    if (message.method === "hello") {
      const pairing = params.pairing as { nonce: string; mode: string; ecdh?: string }
      this.key = String(params.profileId)
      this.nonces = { extension: pairing.nonce, relay: crypto.randomUUID().replaceAll("-", "") }
      this.wantsAead = ScriptedRelay.enableAead && Array.isArray(params.capabilities) && params.capabilities.includes("frame-aead")
      if (pairing.mode === "token") {
        const token = browserToken(this.key, root)
        if (!token) return this.close(4006, "Not paired")
        this.negotiatedToken = token
        this.expected = pairingProof(token, "extension", PORT, this.nonces.extension, this.nonces.relay)
        return this.deliver({
          method: "auth.challenge",
          params: {
            nonce: this.nonces.relay,
            proof: pairingProof(token, "relay", PORT, this.nonces.relay, this.nonces.extension),
            ...(this.wantsAead ? { cipher: "aes-256-gcm" } : {}),
          },
        })
      }
      const exchange = ecdhExchange(pairing.ecdh!)!
      const transcript = { port: PORT, extensionNonce: this.nonces.extension, relayNonce: this.nonces.relay, extensionKey: pairing.ecdh!, relayKey: exchange.publicKey }
      if (pairing.mode === "code") {
        this.exchange = { secret: exchange.secret, transcript }
        return this.deliver({ method: "auth.challenge", params: { nonce: this.nonces.relay, ecdh: exchange.publicKey, protocol: ScriptedRelay.protocol } })
      }
      const session = pairingSessionKey(fs.readFileSync(legacyPairingCodePath(root), "utf8").trim(), exchange.secret, transcript)
      this.issue = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url")
      this.expected = pairingProof(this.issue, "extension", PORT, this.nonces.extension, this.nonces.relay)
      return this.deliver({ method: "auth.challenge", params: { nonce: this.nonces.relay, ecdh: exchange.publicKey, proof: sessionProof(session, "relay"), wrapped: wrapToken(session, this.issue) } })
    }
    if (message.method === "auth.code" && this.exchange) {
      const match = pendingPairingCodeKeys(root)
        .map((codeKey) => ({ codeKey, session: pairingSessionKey(codeKey, this.exchange!.secret, this.exchange!.transcript) }))
        .find(({ session }) => sessionProof(session, "extension") === params.proof)
      if (!match) return this.close(4006, "Pairing failed")
      consumePairingCode(match.codeKey, root)
      const token = issueBrowserToken(this.key, root)
      this.negotiatedToken = token
      this.expected = pairingProof(token, "extension", PORT, this.nonces.extension, this.nonces.relay)
      return this.deliver({
        method: "auth.token",
        params: {
          proof: sessionProof(match.session, "relay"),
          wrapped: wrapToken(match.session, token),
          ...(this.wantsAead ? { cipher: "aes-256-gcm" } : {}),
        },
      })
    }
    if (message.method === "auth.response") {
      if (params.proof !== this.expected) return this.close(4006, "Pairing failed")
      if (this.issue) issueBrowserToken(this.key, root, Date.now(), this.issue)
      if (this.wantsAead && this.negotiatedToken) {
        this.aead = makeRelayAead(this.negotiatedToken, PORT, this.nonces.extension, this.nonces.relay)
      }
      this.paired = true
    }
  }
  deliver(message: Message) {
    this.onmessage?.({ data: JSON.stringify(message) })
  }
  deliverEncrypted(message: Message) {
    if (!this.aead) throw new Error("AEAD not active")
    const frame = this.aead.encrypt(message)
    this.onmessage?.({ data: frame.buffer.slice(frame.byteOffset, frame.byteOffset + frame.byteLength) })
  }
  close(code = 1000, reason = "") {
    if (this.readyState === ScriptedRelay.CLOSED) return
    this.closedCode = code
    this.readyState = ScriptedRelay.CLOSED
    setTimeout(() => this.onclose?.({ code, reason, wasClean: true }), 0)
  }
}

globalThis.fetch = (async () => new Response("not found", { status: 404 })) as unknown as typeof fetch
;(globalThis as { WebSocket: unknown }).WebSocket = ScriptedRelay

await stub.chrome.storage.local.set({ agentRelayPort: PORT })
const { createAgentRelay } = await import("../../src/background/agent-relay")
const relay = createAgentRelay({ changed: () => {}, badgesChanged: () => {} })
const last = () => ScriptedRelay.made.at(-1)!
const stored = async (key: string): Promise<any> => (await stub.chrome.storage.local.get(key))[key]
async function until(check: () => boolean | Promise<boolean>) {
  for (let i = 0; i < 400 && !(await check()); i++) await settle()
  expect(await check()).toBe(true)
}

test("without a token or a code, it waits unpaired", async () => {
  await until(() => relay.state().status === "unpaired")
  await until(() => last()?.received.length === 1)
  expect(last().received[0]).toMatchObject({ method: "protocol", params: { unpaired: true } })
  expect(last().paired).toBe(false)
})

test("an entered code is exchanged for a token, which never crosses the connection in clear", async () => {
  const code = mintPairingCode(root)
  expect((await relay.connectTo("localhost", code.slice(0, 4) + "-" + code.slice(4).toLowerCase())).status).toBe("connected")
  expect(last().paired).toBe(true)
  expect(await stored("agentRelayProvenPort")).toBeUndefined()
  const token = (await stored("agentRelayTokens"))[ADDRESS]
  const profile = (await stored("agentRelayProfile")).id
  expect(token).toBe(browserToken(profile, root))
  const wire = JSON.stringify(last().received)
  expect(wire).not.toContain(token)
  expect(wire).not.toContain(code)
  expect(pendingPairingCodeKeys(root)).toHaveLength(0)
  expect(await stored("agentRelayPairingCode")).toBeUndefined()
  expect(last().received.find((message) => message.method === "hello")?.params?.pairing.mode).toBe("code")
})

test("later connections prove the token", async () => {
  const before = ScriptedRelay.made.length
  last().close(1001)
  await until(() => relay.state().status !== "connected")
  relay.reconnect()
  await until(() => ScriptedRelay.made.length > before && last().paired)
  expect(last().received.find((message) => message.method === "hello")?.params?.pairing.mode).toBe("token")
  expect(relay.state().pairing).toBe("token")
})

test("a refused code is reported and not tried again; the token still works", async () => {
  const outcome = await relay.connectTo("", "ZZZZ-ZZZZ")
  expect(outcome.status).toBe("untrusted")
  expect(relay.state().codeRejected).toBe(true)
  expect(await stored("agentRelayPairingCode")).toBeUndefined()
  relay.reconnect()
  await until(() => last().paired && relay.state().status === "connected")
  expect(last().received.find((message) => message.method === "hello")?.params?.pairing.mode).toBe("token")
  expect(relay.state().codeRejected).toBeUndefined()
})

test("first code pairing keeps the protocol range from the challenge, not the later auth.token", async () => {
  for (const version of [2, 4]) {
    ScriptedRelay.protocol = { min: version, version }
    const outcome = await relay.connectTo("localhost", mintPairingCode(root))
    expect(outcome.status).toBe("incompatible")
    expect(relay.state().skew).toBe(version === 2 ? "update-cli" : "update-extension")
  }
})

test("a protocol refusal can only reload a newer, matching unpacked folder on loopback", async () => {
  const running = "2026-10-01T00:00:00.000Z"
  const newer = "2026-11-01T00:00:00.000Z"
  const store = chrome.runtime.id
  Object.assign(globalThis, { __MYBROWSER_BUILD__: running })
  await stub.chrome.storage.local.remove("agentRelayTokens")
  let reloads = 0
  const attempt = async (id: string, host: string, disk: string, target: string) => {
    Object.assign(chrome.runtime, { id, reload: () => { reloads++ } })
    globalThis.fetch = (async url => String(url).endsWith("/build.json") ? Response.json({ build: disk }) : new Response(null, { status: 404 })) as typeof fetch
    ScriptedRelay.refusal = checkoutReloadPrefix + target
    expect((await relay.connectTo(host, "")).status).toBe("incompatible")
    expect(last().received.map(s => s.method)).toEqual(["protocol"])
    await Bun.sleep(75)
  }
  await attempt(store, "localhost", newer, newer)
  await attempt(unpackedExtensionId, "other.test", newer, newer)
  await attempt(unpackedExtensionId, "localhost", running, running)
  await attempt(unpackedExtensionId, "localhost", running, newer)
  expect(reloads).toBe(0)
  await attempt(unpackedExtensionId, "localhost", newer, newer)
  expect(reloads).toBe(1)
})

test("frame-aead encrypts extension<->relay traffic and closes 4008 on plaintext downgrade", async () => {
  ScriptedRelay.refusal = undefined
  ScriptedRelay.protocol = undefined
  ScriptedRelay.enableAead = true
  try {
    const code = mintPairingCode(root)
    expect((await relay.connectTo("localhost", code)).status).toBe("connected")
    const ws = last()
    expect(ws.aead).toBeDefined()
    await until(() => ws.encryptedReceived.some((m) => m.method === "ready"))
    // Relay sends an encrypted ping; extension decrypts and answers encrypted.
    ws.deliverEncrypted({ id: 77, method: "ping" })
    await until(() => ws.encryptedReceived.some((m) => m.id === 77))
    // Sending a plaintext message after AEAD activation makes the extension close with 4008.
    ws.deliver({ id: 78, method: "ping" })
    await until(() => ws.closedCode === 4008)
  } finally {
    ScriptedRelay.enableAead = false
  }
})
