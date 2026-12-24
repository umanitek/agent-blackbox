// The OpenClaw bridge's reading of a v1 verdict (integrations/openclaw/src/verdictClient.ts `fromV1`): which source
// each v1 Finding tier becomes (test_blackbox_openclaw_v1_tiers). Node loads the .ts as it is (type stripping); a
// resolve hook maps the sources' sibling `./x.js` imports to the `.ts` beside them. Prints {tier: source} as JSON.
import { registerHooks } from "node:module";

registerHooks({
  resolve(specifier, context, next) {
    if (specifier.startsWith("./") && specifier.endsWith(".js") && context.parentURL?.endsWith(".ts")) {   // siblings only: the SDK is built .js
      return next(specifier.slice(0, -3) + ".ts", context);
    }
    return next(specifier, context);
  },
});
const { fromV1 } = await import("../../integrations/openclaw/src/verdictClient.ts");
const tiers = ["verified", "community", "heuristic", "custom", "local", "a-tier-added-later"];
const findings = tiers.map((tier, index) => ({ id: `rule:${index}`, category: "fileaccess", severity: "high", title: "t", tier }));
const verdict = fromV1({ decision: "flag", findings });
console.log(JSON.stringify(Object.fromEntries(tiers.map((tier, index) => [tier, verdict.findings[index].source]))));
