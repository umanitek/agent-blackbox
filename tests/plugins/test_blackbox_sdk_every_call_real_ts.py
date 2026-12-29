"""Every engine SDK call of the TypeScript client, given bad input, on the REAL engine (``-m integration``, the test VM
only): the twin of ``test_blackbox_sdk_every_call_real`` (read it for the inputs and what is held).

The TypeScript signatures follow the Python ones: a Python positional parameter is the TypeScript call's argument in
the same place, and a keyword-only one is a camel-cased key of the call's last argument, its options object. One
script makes every case on one engine and prints each outcome; each case is then one test here, so a failure names
the call, the parameter and the input. The engine going away (a timeout, a lost connection, not running) is its own
outcome, "engine-away", never a refusal, and after each case the script reads the engine's health: an input that hangs
or ends the engine is named by its own case, not hidden as a refusal of every case after it.

The TypeScript client checks the type only of what it transforms itself (``src/arguments.ts``: a mapping it walks, a
list it joins, a switch it reads); every other argument goes to the engine as given, and this test is what proves the
engine refuses each of those that is wrong.
"""

from __future__ import annotations

import inspect
import json
import shutil
import subprocess

import pytest

from tests.plugins._blackbox_every_call import (CALLS, ENGINE_GAPS, NOT_HERE, QUICK, QUICK_TS, REPO, ROUTE, SDK, bad_inputs,
                                               camel, kind_of, target)

import blackbox.client as client_module

TSX = str(REPO / "node_modules/.bin/tsx") if (REPO / "node_modules/.bin/tsx").exists() else shutil.which("tsx")
pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(TSX is None, reason="tsx runs the SDK's TypeScript (npm install in the main checkout)")]


def _base(path: str) -> list:
    """The call's example arguments in TypeScript's shape (the table's ``ts``, else its Python ones)."""
    entry = CALLS[path]
    if "ts" in entry:
        return json.loads(json.dumps(entry["ts"]))
    options = {camel(name): value for name, value in (entry.get("kwargs") or {}).items()}
    return list(entry.get("args") or []) + ([options] if options else [])


def _cases() -> dict[str, dict]:
    """{case id: {path, parameter, why, value, place}} for every parameter of every call; *place* is the argument's
    index, or the options object's key."""
    owner, cases = client_module.Client(None), {}
    for path in sorted(set(CALLS) - NOT_HERE):
        parameters = [p for p in inspect.signature(target(owner, path)).parameters.values()
                      if p.kind not in (p.VAR_KEYWORD, p.VAR_POSITIONAL) and p.name not in QUICK.get(path, {})]
        index = 0
        for parameter in parameters:
            place: int | str = camel(parameter.name) if parameter.kind == parameter.KEYWORD_ONLY else index
            index += parameter.kind != parameter.KEYWORD_ONLY
            for why, value in bad_inputs(kind_of(parameter.annotation)):
                cases[f"{path}-{parameter.name}-{why}-{len(cases)}"] = {
                    "path": path, "parameter": parameter.name, "why": why, "value": value, "place": place,
                    "base": _base(path), "agent": "owner" not in ROUTE[CALLS[path]["op"]].scopes}
    return cases


CASES = _cases()
MARKS = {gap: [pytest.mark.xfail(strict=True, reason=why)] for gap, why in ENGINE_GAPS.items()}

HARNESS = r"""
import { connect, BlackboxError, EngineError, EngineUnavailable, NotFound } from "%(src)s/index.ts";
const cases = %(cases)s, quick = %(quick)s, home = %(home)s;
const camel = (p) => p.split(".").map((part) => part.replace(/_([a-z])/g, (_, c) => c.toUpperCase())).join(".");
const owner = await connect({ home, readRetries: 0, timeoutMs: 40000 });
const agent = await connect({ home, readRetries: 0, timeoutMs: 40000, asAgent: true });
const out = {};
function at(client, p) {
  let holder = client, found = client;
  for (const part of camel(p).split(".")) { holder = found; found = found?.[part]; }
  return [holder, found];
}
async function outcome(run) {
  try {
    const answer = run();
    if (answer && typeof answer[Symbol.asyncIterator] === "function") {
      const iterator = answer[Symbol.asyncIterator]();
      try { await iterator.next(); } finally { await iterator.return?.(); }
    } else await answer;
  } catch (error) {
    if (error instanceof TypeError || error instanceof RangeError) return ["refused", error.message];
    if (error instanceof NotFound) return ["not-found", ""];
    if (error instanceof EngineUnavailable) return ["engine-away", error.constructor.name + ": " + error.message];
    if (error instanceof EngineError) return [(error.status || 500) >= 500 ? "server-error" : "refused", error.message];
    if (error instanceof BlackboxError) return ["refused", error.constructor.name];
    return ["crash", (error?.constructor?.name ?? "") + ": " + (error?.message ?? String(error))];
  }
  return ["answered", ""];
}
for (const [id, c] of Object.entries(cases)) {
  const [holder, method] = at(c.agent ? agent : owner, c.path);
  if (typeof method !== "function") { out[id] = ["crash", "no such call: " + camel(c.path)]; continue; }
  const args = JSON.parse(JSON.stringify(c.base));
  if (typeof c.place === "number") {
    while (args.length <= c.place) args.push("x");
    args[c.place] = c.value;
  } else {
    const last = args[args.length - 1];
    if (!(last && typeof last === "object" && !Array.isArray(last)) || args.length < method.length) {
      while (args.length < method.length - 1) args.push("x");
      args.push({});
    }
    args[args.length - 1][c.place] = c.value;
  }
  if (quick[c.path]) {
    const last = args[args.length - 1];
    if (last && typeof last === "object" && !Array.isArray(last)) Object.assign(last, quick[c.path]); else args.push({ ...quick[c.path] });
  }
  out[id] = await outcome(() => method.apply(holder, args));
  const health = await owner.health();
  if (health.state === "off" || health.state === "starting") out[id] = ["engine-away", "health after the case: " + health.state];
}
process.stdout.write(JSON.stringify(out));
"""


@pytest.fixture(scope="module")
def made(tmp_path_factory, request):
    from _real_engine import real_engine
    script = tmp_path_factory.mktemp("every-call-real") / "every_call_real.mts"
    with real_engine(tmp_path_factory.mktemp("real"), request) as home:
        script.write_text(HARNESS % {"src": (SDK / "typescript" / "src").as_uri(), "cases": json.dumps(CASES),
                                     "quick": json.dumps(QUICK_TS), "home": json.dumps(str(home))}, encoding="utf-8")
        done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=280, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout)


@pytest.mark.parametrize("case", [pytest.param(case, id=case, marks=MARKS.get((c["path"], c["parameter"], c["why"]), []))
                                  for case, c in CASES.items()])
def test_a_typescript_call_given_bad_input_is_refused_and_never_fails(case, made):
    c, (outcome, detail) = CASES[case], made[case]
    seen = (camel(c["path"]), c["place"], c["why"], outcome, detail[:300])
    assert outcome not in ("server-error", "crash", "engine-away"), seen
    if c["why"] in ("wrong type", "negative"):
        assert outcome in ("refused", "not-found"), seen
