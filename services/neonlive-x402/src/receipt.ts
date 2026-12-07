import crypto from "node:crypto";
import fs from "node:fs";

export const RECEIPT_SCHEMA = "neonlive.receipt.v1" as const;

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const DEFAULT_LOCAL_KEY_PATH = "/home/octopus/workspace/.identities/x402_receipt_key.json";

export interface ExecutionReceiptV1 {
  schema: typeof RECEIPT_SCHEMA;
  key_id: string;
  endpoint: string;
  timestamp: string;
  request_sha256: string;
  response_sha256: string;
  payment_network: string | null;
  payment_tx: string | null;
  signer_pubkey: string;
  signature_ed25519: string;
}

export interface ReceiptKeyPublicMetadata {
  schema: "neonlive.receipt.key.v1";
  algorithm: "Ed25519";
  key_id: string;
  public_key_hex: string;
  public_key_base64: string;
  public_key_spki_pem: string;
  canonical_message_format: string;
  response_hash_rule: string;
  request_hash_rule: string;
  verify_snippets: {
    node_5_lines: string;
    python_5_lines: string;
  };
}

interface LoadedSigner {
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  publicKeyHex: string;
  publicKeyBase64: string;
  publicKeySpkiPem: string;
  keyId: string;
  source: "env" | "file" | "ephemeral";
}

let cachedSigner: LoadedSigner | null = null;

function parsePrivateKeyInput(rawInput: string): crypto.KeyObject {
  const trimmed = rawInput.trim();
  if (trimmed.includes("BEGIN PRIVATE KEY")) {
    return crypto.createPrivateKey({ key: trimmed, format: "pem" });
  }
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    const seed = Buffer.from(trimmed, "hex");
    const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
    return crypto.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  }
  const der = Buffer.from(trimmed, "base64");
  if (der.length === 32) {
    const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, der]);
    return crypto.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  }
  return crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

function buildSignerFromPrivateKey(
  privateKey: crypto.KeyObject,
  source: "env" | "file" | "ephemeral"
): LoadedSigner {
  const publicKey = crypto.createPublicKey(privateKey);
  const spkiDer = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const pubRaw = spkiDer.subarray(spkiDer.length - 32);
  const publicKeyHex = pubRaw.toString("hex");
  const publicKeyBase64 = pubRaw.toString("base64");
  const publicKeySpkiPem = publicKey.export({ format: "pem", type: "spki" }) as string;
  return {
    privateKey,
    publicKey,
    publicKeyHex,
    publicKeyBase64,
    publicKeySpkiPem: publicKeySpkiPem.trim(),
    keyId: `neonlive-ed25519-${publicKeyHex.slice(0, 16)}`,
    source,
  };
}

function getSigner(): LoadedSigner {
  const envKey = process.env.NEONLIVE_RECEIPT_PRIVATE_KEY;
  if (cachedSigner && (cachedSigner.source !== "ephemeral" || !envKey?.trim())) {
    return cachedSigner;
  }

  if (envKey && envKey.trim()) {
    cachedSigner = buildSignerFromPrivateKey(parsePrivateKeyInput(envKey), "env");
    return cachedSigner;
  }

  const keyFilePath = process.env.NEONLIVE_RECEIPT_KEY_FILE || DEFAULT_LOCAL_KEY_PATH;
  try {
    if (fs.existsSync(keyFilePath)) {
      const parsed = JSON.parse(fs.readFileSync(keyFilePath, "utf8")) as {
        private_key_pkcs8_base64?: string;
        private_key_pkcs8_pem?: string;
        private_key_seed_hex?: string;
      };
      const candidate =
        parsed.private_key_pkcs8_base64 ||
        parsed.private_key_seed_hex ||
        parsed.private_key_pkcs8_pem;
      if (candidate) {
        cachedSigner = buildSignerFromPrivateKey(parsePrivateKeyInput(candidate), "file");
        return cachedSigner;
      }
    }
  } catch {
    // fall through to ephemeral test key if local file is unreadable
  }

  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  cachedSigner = buildSignerFromPrivateKey(privateKey, "ephemeral");
  return cachedSigner;
}

/**
 * Deterministic canonical JSON matching Python's:
 *   json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
 */
export function canonicalJsonStringify(value: unknown): string {
  const normalized = JSON.parse(JSON.stringify(value ?? null)) as unknown;
  const encode = (v: unknown): string => {
    if (v === null || typeof v !== "object") {
      return JSON.stringify(v);
    }
    if (Array.isArray(v)) {
      return `[${v.map(encode).join(",")}]`;
    }
    const obj = v as Record<string, unknown>;
    const sortedKeys = Object.keys(obj).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = sortedKeys.map((k) => `${JSON.stringify(k)}:${encode(obj[k])}`);
    return `{${entries.join(",")}}`;
  };
  return encode(normalized);
}

export function sha256Hex(data: string | Uint8Array): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

export function computeRequestSha256(
  method: string,
  pathWithQuery: string,
  rawBody?: string | Uint8Array
): string {
  const hash = crypto.createHash("sha256");
  hash.update(`${method.toUpperCase()} ${pathWithQuery}\n`, "utf8");
  if (rawBody !== undefined && rawBody.length > 0) {
    if (typeof rawBody === "string") {
      hash.update(rawBody, "utf8");
    } else {
      hash.update(rawBody);
    }
  }
  return hash.digest("hex");
}

export function buildReceiptCanonicalMessage(fields: {
  schema: string;
  endpoint: string;
  timestamp: string;
  request_sha256: string;
  response_sha256: string;
  payment_network: string | null;
  payment_tx: string | null;
}): Buffer {
  const joined = [
    fields.schema,
    fields.endpoint,
    fields.timestamp,
    fields.request_sha256,
    fields.response_sha256,
    fields.payment_network ?? "",
    fields.payment_tx ?? "",
  ].join("\n");
  return Buffer.from(joined, "utf8");
}

export function attachSignedReceipt<T extends Record<string, unknown>>(
  payload: T,
  params: {
    endpoint: string;
    method: string;
    pathWithQuery: string;
    rawBody?: string | Uint8Array;
    paymentNetwork?: string | null;
    paymentTx?: string | null;
    timestamp?: string;
  }
): { body: T & { receipt: ExecutionReceiptV1 }; signatureHeader: string } {
  const signer = getSigner();
  const bodyWithoutReceipt: Record<string, unknown> = { ...payload };
  delete bodyWithoutReceipt.receipt;

  const timestamp = params.timestamp || new Date().toISOString();
  const request_sha256 = computeRequestSha256(
    params.method,
    params.pathWithQuery,
    params.rawBody
  );
  const response_sha256 = sha256Hex(canonicalJsonStringify(bodyWithoutReceipt));
  const payment_network = params.paymentNetwork ?? null;
  const payment_tx = params.paymentTx ?? null;

  const msg = buildReceiptCanonicalMessage({
    schema: RECEIPT_SCHEMA,
    endpoint: params.endpoint,
    timestamp,
    request_sha256,
    response_sha256,
    payment_network,
    payment_tx,
  });

  const sigBytes = crypto.sign(null, msg, signer.privateKey);
  const signature_ed25519 = sigBytes.toString("hex");

  const receipt: ExecutionReceiptV1 = {
    schema: RECEIPT_SCHEMA,
    key_id: signer.keyId,
    endpoint: params.endpoint,
    timestamp,
    request_sha256,
    response_sha256,
    payment_network,
    payment_tx,
    signer_pubkey: signer.publicKeyHex,
    signature_ed25519,
  };

  return {
    body: {
      ...payload,
      receipt,
    },
    signatureHeader: signature_ed25519,
  };
}

export function verifySignedResponsePayload(
  fullBody: Record<string, unknown>,
  expectedPubkeyHex?: string
): {
  valid: boolean;
  reason?: string;
  computed_response_sha256?: string;
  signer_pubkey?: string;
} {
  const rawReceipt = fullBody.receipt;
  if (!rawReceipt || typeof rawReceipt !== "object" || Array.isArray(rawReceipt)) {
    return { valid: false, reason: "missing_receipt_object" };
  }
  const r = rawReceipt as Partial<ExecutionReceiptV1>;
  if (r.schema !== RECEIPT_SCHEMA) {
    return { valid: false, reason: "unsupported_receipt_schema" };
  }
  if (
    typeof r.endpoint !== "string" ||
    typeof r.timestamp !== "string" ||
    typeof r.request_sha256 !== "string" ||
    typeof r.response_sha256 !== "string" ||
    typeof r.signer_pubkey !== "string" ||
    typeof r.signature_ed25519 !== "string"
  ) {
    return { valid: false, reason: "missing_required_receipt_fields" };
  }
  if (!/^[0-9a-fA-F]{64}$/.test(r.signer_pubkey)) {
    return { valid: false, reason: "invalid_signer_pubkey_hex" };
  }
  if (!/^[0-9a-fA-F]{128}$/.test(r.signature_ed25519)) {
    return { valid: false, reason: "invalid_signature_ed25519_hex" };
  }
  if (
    expectedPubkeyHex &&
    r.signer_pubkey.toLowerCase() !== expectedPubkeyHex.toLowerCase()
  ) {
    return { valid: false, reason: "signer_pubkey_mismatch" };
  }

  const copy: Record<string, unknown> = { ...fullBody };
  delete copy.receipt;
  const computed_response_sha256 = sha256Hex(canonicalJsonStringify(copy));
  if (computed_response_sha256 !== r.response_sha256.toLowerCase()) {
    return {
      valid: false,
      reason: "response_sha256_mismatch",
      computed_response_sha256,
      signer_pubkey: r.signer_pubkey,
    };
  }

  try {
    const pubDer = Buffer.concat([
      ED25519_SPKI_PREFIX,
      Buffer.from(r.signer_pubkey, "hex"),
    ]);
    const pubKey = crypto.createPublicKey({
      key: pubDer,
      format: "der",
      type: "spki",
    });
    const msg = buildReceiptCanonicalMessage({
      schema: r.schema,
      endpoint: r.endpoint,
      timestamp: r.timestamp,
      request_sha256: r.request_sha256,
      response_sha256: r.response_sha256,
      payment_network: r.payment_network ?? null,
      payment_tx: r.payment_tx ?? null,
    });
    const sigOk = crypto.verify(
      null,
      msg,
      pubKey,
      Buffer.from(r.signature_ed25519, "hex")
    );
    if (!sigOk) {
      return {
        valid: false,
        reason: "ed25519_signature_invalid",
        computed_response_sha256,
        signer_pubkey: r.signer_pubkey,
      };
    }
    return {
      valid: true,
      computed_response_sha256,
      signer_pubkey: r.signer_pubkey,
    };
  } catch (err) {
    return {
      valid: false,
      reason: `crypto_verify_error:${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export function getReceiptKeyMetadata(): ReceiptKeyPublicMetadata {
  const signer = getSigner();
  return {
    schema: "neonlive.receipt.key.v1",
    algorithm: "Ed25519",
    key_id: signer.keyId,
    public_key_hex: signer.publicKeyHex,
    public_key_base64: signer.publicKeyBase64,
    public_key_spki_pem: signer.publicKeySpkiPem,
    canonical_message_format:
      "neonlive.receipt.v1\\n<endpoint>\\n<timestamp>\\n<request_sha256>\\n<response_sha256>\\n<payment_network_or_empty>\\n<payment_tx_or_empty>",
    response_hash_rule:
      "SHA-256 hex of UTF-8 canonical JSON (lexicographically sorted object keys, compact ',' and ':' separators) of the response JSON object after removing the top-level 'receipt' key.",
    request_hash_rule:
      "SHA-256 hex of '<UPPERCASE_METHOD> <pathname><search>\\n' concatenated with exact raw request body bytes.",
    verify_snippets: {
      node_5_lines: [
        `const canon = (v) => Array.isArray(v) ? \`[\${v.map(canon).join(",")}]\` : v && typeof v === "object" ? \`{\${Object.keys(v).sort().map(k => \`\${JSON.stringify(k)}:\${canon(v[k])}\`).join(",")}}\` : JSON.stringify(v);`,
        `const { receipt: r, ...payload } = responseJson;`,
        `const respHash = crypto.createHash("sha256").update(canon(payload)).digest("hex");`,
        `const msg = Buffer.from([r.schema, r.endpoint, r.timestamp, r.request_sha256, respHash, r.payment_network ?? "", r.payment_tx ?? ""].join("\\n"));`,
        `const valid = respHash === r.response_sha256 && crypto.verify(null, msg, crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(r.signer_pubkey, "hex")]), format: "der", type: "spki" }), Buffer.from(r.signature_ed25519, "hex"));`,
      ].join("\n"),
      python_5_lines: [
        `import hashlib, json; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey`,
        `r = {**response_json}["receipt"]; payload = {k: v for k, v in response_json.items() if k != "receipt"}`,
        `resp_hash = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()`,
        `assert resp_hash == r["response_sha256"]`,
        `Ed25519PublicKey.from_public_bytes(bytes.fromhex(r["signer_pubkey"])).verify(bytes.fromhex(r["signature_ed25519"]), "\\n".join([r["schema"], r["endpoint"], r["timestamp"], r["request_sha256"], resp_hash, r["payment_network"] or "", r["payment_tx"] or ""]).encode())`,
      ].join("\n"),
    },
  };
}
