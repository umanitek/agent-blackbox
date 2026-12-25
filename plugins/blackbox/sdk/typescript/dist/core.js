/**
 * `@umanitek/blackbox/core`: everything of the SDK that needs no Node — for a browser view or any runtime that
 * brings its own HTTP (`Requester`). It never imports a Node module (a test follows its whole import graph).
 *
 *   import { Findings, models, type Requester } from "@umanitek/blackbox/core";
 *   const viaFetch: Requester = { request: async (method, path, options) => { ... fetch(...) ... } };
 *   const page = await new Findings(viaFetch).list({ limit: 20 });
 *
 * The connection rule (finding the engine, proving it, the owner key) is Node-only and stays in the main entry:
 * a browser view never holds the owner key (the companion app runs the real client in its own process).
 */
export * from "./errors.js";
export { Events, EventStream, Subscription } from "./events.js";
export * as models from "./generated/models.js"; // the records, as models.Verdict, models.Settings, …
export { ROUTES } from "./generated/models.js";
export * from "./agent_namespaces.js";
export * from "./namespaces.js";
export * from "./shield_namespaces.js";
export { HELD } from "./wire.js";
