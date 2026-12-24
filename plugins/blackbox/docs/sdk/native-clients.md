# Native clients: the engine proof

The Python and TypeScript clients do everything on this page for you. Read it when you write a client in another
language, for example the native side of a companion app. Your client must do exactly what the two SDK clients do,
step by step. Check your code against the [test vectors](conformance/engine-proof-vectors.json): the two SDK clients
and Blackbox itself are tested against the same file.

Every value in the vectors is test data, not a secret.

## 1. Find the engine and its owner key

Blackbox keeps two files in its home folder. The home is the one you are given, else `BLACKBOX_HOME`.

- `engine.json`: `port`, `instance_id`, `api` and `engine_version` (no secret).
- `dashboard-change.key`: the owner key, as text.

Read the owner key only if the file is a regular file, owned by you, with no group or other permission bits, and
not a link. Make every check and the read on one open file, never the path twice: otherwise the file can be swapped
between them. Decode it as UTF-8, drop a byte-order mark, and trim the whitespace at both ends. If any check fails,
you have no owner key: connect as an agent client, which sends no secret.

When you did not get a home and asked the port instead (`GET /api/v1/health` names the engine's `home`):

- believe that home only if it is the one you expect, `<HERMES_HOME>/blackbox` (by default `~/.hermes/blackbox`; when
  `HERMES_HOME` is a named profile, `<root>/profiles/<name>`, it is the root's `<root>/blackbox`: every profile shares one engine);
- believe it only if its `engine.json` names the same port.

Any program can set up a home and a key of its own.

## 2. Prove the engine before you send anything secret

Do this on every connection, before its first owner request, and keep the request on the same connection.

1. Open one TCP connection to `127.0.0.1` on the recorded port: no proxy, no redirect. It must be one real
   connection that carries both the proof and the request. Turn off your HTTP library's connection pooling,
   automatic reconnect and retry for it. If the connection closes before your owner request is sent, start again
   from step 1 on a new connection.
2. Make a fresh nonce for every proof:
   - at least 24 bytes (192 bits) from the operating system's cryptographic random source;
   - written as base64url without padding (what both SDK clients send);
   - never reused, and never a counter, a timestamp or a weaker random.
   The health route answers without a key, so with a nonce it could guess, a program could collect proofs ahead of
   time and replay one after the engine stops.
3. On that connection, send `GET /api/v1/health?nonce=<nonce>`. The answer is `200` with a JSON body. Its `proof` is
   the engine's signature.
4. Compute what the engine must have signed, and compare it with `proof` in constant time:

   ```text
   proof key = hex( HMAC-SHA256( key = UTF-8 bytes of the owner key, message = "blackbox-proof-key/v1" ) )
   message   = "blackbox-engine-proof/v1" + "\n" + nonce + "\n" + port + "\n" + instance_id
   proof     = hex( HMAC-SHA256( key = UTF-8 bytes of the proof key's hex text, message = UTF-8 bytes of message ) )
   ```

   - `hex` is lowercase hexadecimal.
   - `port` is the port from `engine.json`, in decimal.
   - `instance_id` is the one from `engine.json`.
   - The owner key is used as its text, never decoded.

5. If `proof` is missing or different, stop. The same goes for an answer that is not `200` or not JSON. The program
   on that port is not the engine your record names: send nothing secret to it. The SDK clients raise
   `EngineIdentityUnproven`. There is no fallback: never retry with the raw owner key, an older route or another
   port.

Why it holds:

- only a holder of the owner key can sign a fresh nonce, so a program that took the port can not;
- the signature names the port the engine is bound to, so a program relaying to the real engine on another port
  gets a proof for the wrong port.

Vectors: `owner`, `proof_hmac_of_owner` (the proof key) and `proofs` (each with its `message`).

## 3. Send the request with the bearer

On the same proven connection, send the request with the header `X-Blackbox-Token: <bearer>`:

```text
bearer = hex( HMAC-SHA256( key = UTF-8 bytes of the owner key, message = "blackbox-bearer/v1" ) )
```

The raw owner key is never sent. A connection that did not prove itself never sees the bearer: prove each new
connection again, as the SDK clients do for every owner request.

The bearer is as powerful as the owner key. Never log it or store it; keep it in memory only for the request that
carries it.

Vector: `bearer`.

## 4. A companion app's signatures

A companion app the person paired answers held changes in their name with a key of its own: 32 random bytes, sent
as 64 hexadecimal characters. Both of its signatures are HMAC-SHA256 with those 32 bytes, never the hex text, over
a UTF-8 message, written as lowercase hexadecimal.

- **Pairing a new key** (`approvals.pair`, `POST /api/v1/pairing` with `{"key": <new hex>, "proof": <proof>}`):
  sign `pair:<new key hex>` with the key in force. A first key, which has no key in force, is sent without a proof,
  and Blackbox holds it until the person confirms it. Vector: `pairing`.
- **Answering a held change** (`approvals.answer`, `POST /api/v1/approvals/<id>/answer` with
  `{"approve": true or false, "proof": <proof>}`): sign `<approve|deny>:<id>:<route>:<body_sha256>`, with `id`,
  `route` and `body_sha256` taken from the held change's own record (`approvals.waiting` or `approvals.get`). Vectors:
  `answers`.

Blackbox also checks the process that sends a pairing or an answer. A process that an agent started, drives or
scopes, or one whose details could not be read, is never the companion app, whatever key it holds.

## Check your client

- Reproduce every value in [the vectors](conformance/engine-proof-vectors.json) from its inputs.
- Then connect to a running Blackbox, prove it and make one owner call. The engine's own tests do the same: they run
  the vectors through both SDK clients and Blackbox's signer, and run the whole proof against the real engine
  process.
