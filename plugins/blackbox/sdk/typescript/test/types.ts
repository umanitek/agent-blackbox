/**
 * The clients' type contract, checked by `tsc --noEmit` and never run: the owner's calls type-check from the plain
 * `connect()` the docs show, and an agent client (`asAgent: true`) has no owner namespaces.
 */

import { connect, type AgentClient, type Client } from "../src/index.ts";
import type { FakeEngine } from "../src/testing.ts";

export async function theDocumentedOwnerUsageTypeChecks(): Promise<void> {
  const bb: Client = await connect();
  await bb.settings.update({ mode: "audit" });
  await bb.approvals.waiting();
}

export async function anAgentClientHasNoOwnerNamespaces(): Promise<AgentClient> {
  const agent = await connect({ asAgent: true });
  // @ts-expect-error an agent client has no settings
  void agent.settings;
  return agent;
}

export async function aFakeEnginesConnectIsTypedAsConnectIs(fake: FakeEngine, flag: boolean): Promise<Client | AgentClient> {
  const bb: Client = await fake.connect();
  await bb.settings.get();
  const agent = await fake.connect({ asAgent: true });
  // @ts-expect-error an agent client has no settings
  void agent.settings;
  return fake.connect({ asAgent: flag });
}

export async function aPlainBooleanTypeChecksAsEither(flag: boolean): Promise<Client | AgentClient> {
  return connect({ asAgent: flag });
}

import type * as m from "../src/generated/models.ts";

/** Open enums (benchmark gap 13): a value a newer engine sends still type-checks; the known ones are listed. */
export function aValueANewerEngineSendsTypeChecks(): m.Health["state"][] {
  const known: m.Health["state"] = "degraded";
  const newer: m.Health["state"] = "a-state-a-newer-engine-sends";
  const code: m.ErrorBody["code"] = "not_found";
  return [known, newer, code];
}
