/**
 * Whether a group is the person's own user-private group: the one group a file of theirs may be writable by and still
 * be theirs alone (a live round on a fresh Ubuntu desktop, 2026-12-24).
 *
 *   personalGroup(found.gid)   // -> true only for this user's primary group, named after them, with no one else in it
 *
 * WHY: Ubuntu (and Debian, Fedora) give every account its own group and a umask of 002, so the folders a person makes
 * are group-writable by that group, which holds only them. The runner lookup's file checks refused every group-write,
 * so on a stock Ubuntu desktop the listener proof could never run and OpenClaw's calls were judged by the plugin. A
 * group-writable file is still the person's alone when its group is THEIR private group: their primary group, named
 * after them, with no members, and no other account whose primary group it is. Any shared group (a `users`, `staff`
 * or project group) still refuses.
 *
 * What it asks: the system's own account lookups, never the account files themselves (the catalogue's security scan
 * refuses a plugin that reads them, and the lookups see a directory service, LDAP or sssd, too). Node has no getgrgid,
 * so the system's `getent` answers, run by its fixed places (never PATH, which the agent's process sets), with an
 * empty environment, a time bound and a size bound: `getent group` and `getent passwd` list every group and account
 * the system enumerates (one group of that number, one account whose primary group it is), and `getent group <gid>`
 * is the answer the system itself gives for the number (it must name the same group with no members). Any lookup
 * that can not answer refuses. A directory that does not enumerate its accounts is not seen by the listing: what it
 * serves under the same number is refused only when the number's own answer shows it. The Python client's
 * `platform/owner_group.py` asks the same lookups (grp, pwd) by the same rule.
 *
 * Pattern: Strategy. `AccountLookups` is the source the rule reads; `systemLookups()` is the real one, and a test
 * gives its own `getent` stand-in to `lookupsFrom`.
 */

import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";

/** One group as the system lists it. */
export interface GroupEntry {
  name: string;
  gid: number;
  members: string[];
}

/** One account as the system lists it: its name, number and primary group. */
export interface UserEntry {
  name: string;
  uid: number;
  gid: number;
}

/** The account lookups the rule reads; each answers null when it can not. */
export interface AccountLookups {
  /** Every group the system lists. */
  groups: () => GroupEntry[] | null;
  /** Every account the system lists. */
  users: () => UserEntry[] | null;
  /** The system's own answer for group *gid*. */
  group: (gid: number) => GroupEntry | null;
}

/** Runs `getent` with *args* and gives its output; null when it can not answer. */
export type Getent = (args: string[]) => string | null;

/** The system's getent, by its fixed places (never PATH, which the agent's process sets). */
const GETENT_PLACES = ["/usr/bin/getent", "/bin/getent"];
/** How long one lookup may take (NSS may ask a directory service). */
const GETENT_TIMEOUT_MS = 2000;
/** The most one listing may print (a machine's are a few KiB; a bigger one refuses). */
const MAX_LISTING_BYTES = 4 * 1024 * 1024;
/** A number as the system writes it: ASCII digits, the whole field. */
const NUMBER = /^[0-9]+$/;

/** The real `getent` (module doc); null when there is none, it fails, takes too long or prints too much. */
export function systemGetent(args: string[]): string | null {
  const getent = GETENT_PLACES.find((place) => {
    try {
      return fs.statSync(place).isFile();
    } catch {
      return false;
    }
  });
  if (getent === undefined) return null;
  try {
    return execFileSync(getent, args, {
      encoding: "utf8", timeout: GETENT_TIMEOUT_MS, maxBuffer: MAX_LISTING_BYTES, env: {}, stdio: ["ignore", "pipe", "ignore"],
    });
  } catch {
    return null;
  }
}

function lines(text: string | null): string[][] | null {
  return text === null ? null : text.split("\n").filter((line) => line !== "").map((line) => line.split(":"));
}

function groupsOf(text: string | null): GroupEntry[] | null {
  return lines(text)?.filter((fields) => fields.length >= 4 && NUMBER.test(fields[2]))
    .map((fields) => ({ name: fields[0], gid: Number(fields[2]), members: fields[3].split(",").filter((member) => member !== "") })) ?? null;
}

function usersOf(text: string | null): UserEntry[] | null {
  return lines(text)?.filter((fields) => fields.length >= 4 && NUMBER.test(fields[2]) && NUMBER.test(fields[3]))
    .map((fields) => ({ name: fields[0], uid: Number(fields[2]), gid: Number(fields[3]) })) ?? null;
}

/** The lookups *getent* answers; each listing is asked once for the life of the returned object (one proof). */
export function lookupsFrom(getent: Getent): AccountLookups {
  let groups: GroupEntry[] | null | undefined;
  let users: UserEntry[] | null | undefined;
  const asked = new Map<number, GroupEntry | null>();
  return {
    groups: () => (groups === undefined ? (groups = groupsOf(getent(["group"]))) : groups),
    users: () => (users === undefined ? (users = usersOf(getent(["passwd"]))) : users),
    group: (gid) => {
      if (!asked.has(gid)) {
        const found = groupsOf(getent(["group", String(gid)]));
        asked.set(gid, found !== null && found.length === 1 && found[0].gid === gid ? found[0] : null);
      }
      return asked.get(gid) ?? null;
    },
  };
}

/** The system's lookups, fresh for one proof (nothing is kept past it). */
export function systemLookups(): AccountLookups {
  return lookupsFrom(systemGetent);
}

/** Whether *gid* is this user's own private group (module doc); false when a lookup can not answer. */
export function personalGroup(gid: number, lookups: AccountLookups = systemLookups()): boolean {
  const uid = process.getuid?.();
  if (uid === undefined || gid !== process.getgid?.()) return false;
  const me = os.userInfo().username;
  const groups = lookups.groups();
  const listed = groups?.filter((group) => group.gid === gid) ?? [];
  if (listed.length !== 1 || listed[0].name !== me || listed[0].members.length !== 0) return false;
  const primary = lookups.users()?.filter((user) => user.gid === gid) ?? [];
  if (primary.length !== 1 || primary[0].uid !== uid) return false;
  const system = lookups.group(gid);
  return system !== null && system.name === me && system.members.length === 0;
}
