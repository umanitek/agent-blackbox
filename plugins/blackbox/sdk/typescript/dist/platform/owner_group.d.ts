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
/** The real `getent` (module doc); null when there is none, it fails, takes too long or prints too much. */
export declare function systemGetent(args: string[]): string | null;
/** The lookups *getent* answers; each listing is asked once for the life of the returned object (one proof). */
export declare function lookupsFrom(getent: Getent): AccountLookups;
/** The system's lookups, fresh for one proof (nothing is kept past it). */
export declare function systemLookups(): AccountLookups;
/** Whether *gid* is this user's own private group (module doc); false when a lookup can not answer. */
export declare function personalGroup(gid: number, lookups?: AccountLookups): boolean;
