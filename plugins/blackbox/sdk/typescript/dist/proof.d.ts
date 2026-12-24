/**
 * The engine's proof that it is the engine the record names, and the credential sent after it — the same as
 * the Python client's `proof` (design §3.3, the security review).
 *
 * Two keys are derived from the owner key and the raw key never leaves the program: the PROOF key
 * (`HMAC(key, "blackbox-proof-key/v1")`), which the engine signs `blackbox-engine-proof/v1 \n nonce \n port \n
 * instance` with, and the BEARER (`HMAC(key, "blackbox-bearer/v1")`), which a request carries once its
 * connection is proven (J13).
 */
export declare const CONTEXT = "blackbox-engine-proof/v1";
/** The credential a proven connection carries (never the raw key). */
export declare function bearer(key: string): string;
export declare function newNonce(): string;
export declare function sign(key: string, nonce: string, port: number, instanceId: string): string;
export declare function verify(key: string, nonce: string, port: number, instanceId: string, proof: unknown): boolean;
