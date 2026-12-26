/**
 * Client-side OSV vulnerability lookup for dependency auto-discovery.
 *
 * A tiny, dependency-free helper around `https://api.osv.dev/v1/query` using the
 * global `fetch` (Node >=18). It is the DISCOVERY nomination layer for
 * dependencies: when an install is detected whose package is NOT already in the
 * graph ruleset, `lookup` asks OSV whether that exact `package@version` is
 * known-vulnerable. If so, the caller auto-submits a candidate dependency threat.
 *
 * Faithful port of `plugins/blackbox/detection/osv.py`. Design constraints:
 *   - global `fetch` only — no new runtime dependency.
 *   - fail-open — any transport/parse error resolves to null (no finding).
 *   - short timeout — never delays the agent loop meaningfully.
 *   - privacy — only OSV-*vulnerable* installs are ever surfaced; a clean
 *     package resolves to null and is never reported.
 *   - cached — an in-memory dedupe cache keyed by `eco:name@version` so a
 *     repeated install in the same process makes at most one network call.
 */
import type { OsvHit } from "./detection.js";
import { SEVERITY_ORDER, SEVERITY_RANK, normalizeSeverity, type BlackboxSeverity } from "./quads.js";

const OSV_URL = "https://api.osv.dev/v1/query";
const TIMEOUT_MS = 3000;

/**
 * Blackbox ecosystem slug → OSV ecosystem name. `homebrew` has no OSV
 * ecosystem, so it is intentionally absent (skipped, never looked up).
 */
const ECOSYSTEM_MAP: Record<string, string> = {
  npm: "npm",
  pypi: "PyPI",
  cargo: "crates.io",
  rubygems: "RubyGems",
};

// In-memory result cache. Value is the OsvHit or null (clean/skip).
const cache = new Map<string, OsvHit | null>();

/** Map a Blackbox ecosystem slug to its OSV name, or null to skip. */
export function osvEcosystem(ecosystem: string): string | null {
  return ECOSYSTEM_MAP[(ecosystem || "").trim().toLowerCase()] ?? null;
}

/** What an advisory with no usable severity label counts as. */
const UNLABELLED_SEVERITY: BlackboxSeverity = "high";
/** OSV's malicious-package database uses MAL- advisory ids. */
const MALWARE_ADVISORY_PREFIX = "MAL-";

type OsvRecord = Record<string, unknown>;

/** The severity label an OSV record carries, as written; "" when none. */
function severityLabel(vuln: OsvRecord): string {
  const affected = Array.isArray(vuln.affected) ? vuln.affected : [];
  for (const holder of [vuln, ...affected]) {
    const dbs = holder && typeof holder === "object" ? (holder as OsvRecord).database_specific : undefined;
    const label = dbs && typeof dbs === "object" ? String((dbs as OsvRecord).severity ?? "").trim() : "";
    if (label) return label;
  }
  return "";
}

/**
 * Where a record's label stands on Blackbox's ladder; -1 when it has none the ladder knows. WHY unlabelled ranks
 * last: PyPI and crates.io list most advisories twice, once without a label; read as "high" the twin would raise
 * every such package.
 */
function rankOf(vuln: OsvRecord): number {
  const label = severityLabel(vuln);
  const level = normalizeSeverity(label);   // "info" is also what it answers for a label it does not know
  return level === "info" && label.toLowerCase() !== "info" ? -1 : SEVERITY_RANK[level];
}

/**
 * The hit an OSV answer gives, or null when it names no advisory: the WORST label among the package's advisories
 * and the advisory that has it; a malicious-package advisory is named before any other and never reads below
 * `UNLABELLED_SEVERITY`. Port of Python `osv._finding`; one test holds both.
 */
function hitFrom(vulns: unknown): OsvHit | null {
  if (!Array.isArray(vulns) || vulns.length === 0) return null;
  const found = vulns.filter((v): v is OsvRecord => !!v && typeof v === "object" && !Array.isArray(v));
  const records: OsvRecord[] = found.length > 0 ? found : [{}];
  const worst = records.reduce((a, b) => (rankOf(b) > rankOf(a) ? b : a));
  const malicious = records.find((v) => String(v.id ?? "").toUpperCase().startsWith(MALWARE_ADVISORY_PREFIX));
  const unlabelled = SEVERITY_RANK[UNLABELLED_SEVERITY];
  let rank = rankOf(worst) >= 0 ? rankOf(worst) : unlabelled;
  if (malicious) rank = Math.max(rank, unlabelled);
  return { advisoryId: String((malicious ?? worst).id || "OSV"), severity: SEVERITY_ORDER[rank] };
}

async function query(
  osvEco: string,
  name: string,
  version: string,
): Promise<Record<string, unknown> | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(OSV_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ package: { ecosystem: osvEco, name }, version }),
      signal: controller.signal,
    });
    if (!res.ok) return null;
    return (await res.json()) as Record<string, unknown>;
  } catch {
    return null; // fail open
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Return `{advisoryId, severity}` if OSV knows `name@version` vulnerable.
 * Resolves to null when the package is clean, the ecosystem is unsupported, the
 * version is missing, or anything fails (fail-open). Cached per process.
 * Port of Python `osv.lookup`.
 */
export async function lookup(
  ecosystem: string,
  name: string,
  version: string,
): Promise<OsvHit | null> {
  const eco = (ecosystem || "").trim().toLowerCase();
  const pkg = (name || "").trim();
  const ver = (version || "").trim();
  if (!pkg || !ver) return null;
  const osvEco = osvEcosystem(eco);
  if (!osvEco) return null;
  const key = `${eco}:${pkg.toLowerCase()}@${ver}`;
  if (cache.has(key)) return cache.get(key) ?? null;
  const data = await query(osvEco, pkg, ver);
  const result = hitFrom(data?.vulns);
  cache.set(key, result);
  return result;
}
