/**
 * The engine's proof that it is the engine the record names, and the credential sent after it — the same as
 * the Python client's `proof` (design §3.3, the security review).
 *
 * Two keys are derived from the owner key and the raw key never leaves the program: the PROOF key
 * (`HMAC(key, "blackbox-proof-key/v1")`), which the engine signs `blackbox-engine-proof/v1 \n nonce \n port \n
 * instance` with, and the BEARER (`HMAC(key, "blackbox-bearer/v1")`), which a request carries once its
 * connection is proven (J13).
 */

import crypto from "node:crypto";

export const CONTEXT = "blackbox-engine-proof/v1";
const PROOF_KEY_CONTEXT = "blackbox-proof-key/v1";
const BEARER_CONTEXT = "blackbox-bearer/v1";

function derive(key: string, context: string): string {
  return crypto.createHmac("sha256", key).update(context).digest("hex");
}

/** The credential a proven connection carries (never the raw key). */
export function bearer(key: string): string { return derive(key, BEARER_CONTEXT); }

export function newNonce(): string {
  return crypto.randomBytes(24).toString("base64url");
}

export function sign(key: string, nonce: string, port: number, instanceId: string): string {
  return crypto.createHmac("sha256", derive(key, PROOF_KEY_CONTEXT)).update([CONTEXT, nonce, String(port), instanceId].join("\n")).digest("hex");
}

export function verify(key: string, nonce: string, port: number, instanceId: string, proof: unknown): boolean {
  if (typeof proof !== "string") return false;
  const expected = Buffer.from(sign(key, nonce, port, instanceId), "utf8");
  const given = Buffer.from(proof, "utf8");
  return expected.length === given.length && crypto.timingSafeEqual(expected, given);
}
