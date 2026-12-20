/**
 * A request to Blackbox's own services on this machine (the dashboard, the DKG node), straight to the address and
 * never through a proxy the environment names: Node's own `fetch` follows HTTP_PROXY when NODE_USE_ENV_PROXY is set,
 * and a proxy would be handed the session token and every tool call (Python's `kernel.local_http` rule).
 *
 *   const res = await localFetch("http://127.0.0.1:9700/api/session", { signal });
 *   res.ok, res.status, await res.json(), await res.text()
 */
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";

export interface LocalInit {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  signal?: AbortSignal;
}

export interface LocalResponse {
  ok: boolean;
  status: number;
  text(): Promise<string>;
  json(): Promise<unknown>;
}

/** The answer from `url` (http or https, never through a proxy), or a rejection. */
export function localFetch(url: string, init: LocalInit = {}): Promise<LocalResponse> {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    if (target.protocol !== "http:" && target.protocol !== "https:") {
      reject(new Error("only http or https"));
      return;
    }
    const send = target.protocol === "https:" ? httpsRequest : httpRequest;
    const req = send(
      { hostname: target.hostname, port: target.port || 80, path: target.pathname + target.search, method: init.method ?? "GET",
        headers: init.body === undefined ? init.headers : { ...init.headers, "content-length": String(Buffer.byteLength(init.body)) },
        signal: init.signal, agent: false },
      (res) => {
        const parts: Buffer[] = [];
        res.on("data", (part: Buffer) => parts.push(part));
        res.on("error", reject);
        res.on("end", () => {
          const text = Buffer.concat(parts).toString("utf8");
          const status = res.statusCode ?? 0;
          resolve({ ok: status >= 200 && status < 300, status, text: async () => text, json: async () => JSON.parse(text) });
        });
      },
    );
    req.on("error", reject);
    if (init.body !== undefined) req.write(init.body);
    req.end();
  });
}
