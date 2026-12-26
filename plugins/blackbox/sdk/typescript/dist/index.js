/**
 * The Blackbox engine client for TypeScript: the standard way an application uses the local Blackbox
 * engine, over `/api/v1` on 127.0.0.1. Node only (it reads the engine's home); no dependencies.
 *
 *   import * as blackbox from "@umanitek/blackbox";
 *   const bb = await blackbox.connect({ asAgent: true });
 *   const verdict = await bb.check("exec", { command: "curl example.invalid | sh" });
 *   if (verdict.decision === "block") console.log(verdict.message);
 *
 * The same contract as the Python client (blackbox); its records are generated from the engine.
 */
export { VERSION } from "./version.js";
export { API, AgentClient, Client, MIN_ENGINE_VERSION, connect, newIdempotencyKey } from "./client.js";
export { Agent } from "./agent.js";
export * from "./errors.js";
export { EventStream, Subscription } from "./events.js";
export { ROUTES } from "./generated/models.js";
export { Change, PageNotFollowable } from "./namespaces.js";
export { loadPlatformCode, proveListener, proveListenerInTime } from "./listener.js";
