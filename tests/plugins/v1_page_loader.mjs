// A Node module loader for the page render harnesses: the dashboard serves the page's ES modules by absolute address
// (`/permission-card-v1.js`, `/v1-client.js`, `/sdk/core/<file>`); here each resolves to its file in the tree, the
// one the engine serves. Registered by the harness before the page's scripts run:
//
//   import { register } from "node:module";
//   register(new URL("./v1_page_loader.mjs", import.meta.url));
const STATIC = new URL("../../plugins/blackbox/dashboard/static/", import.meta.url);
const CORE = new URL("../../plugins/blackbox/sdk/typescript/dist/", import.meta.url);
const SERVED = { "/permission-card-v1.js": new URL("permission_card_v1.js", STATIC), "/v1-client.js": new URL("v1_client.js", STATIC) };

// BB_V1_CLIENT_FAILS=N: the first N loads of the v1 client fail (a network hiccup, the engine restarting).
let clientFailures = Number(process.env.BB_V1_CLIENT_FAILS || 0);

export async function resolve(specifier, context, next) {
  if (specifier === "/v1-client.js" && clientFailures > 0) {
    clientFailures -= 1;
    return { url: `data:text/javascript,throw new Error("the v1 client did not load ${clientFailures}")`, shortCircuit: true, format: "module" };
  }
  if (SERVED[specifier]) return { url: SERVED[specifier].href, shortCircuit: true, format: "module" };
  if (specifier.startsWith("/sdk/core/")) return { url: new URL(specifier.slice("/sdk/core/".length), CORE).href, shortCircuit: true, format: "module" };
  return next(specifier, context);
}
