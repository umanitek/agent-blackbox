/**
 * The checks a namespace makes of an argument it turns into a request itself: a list it joins, a mapping it walks, a
 * switch it reads. Each throws a `TypeError` naming the parameter, before anything is sent. The client checks only what
 * it transforms: an argument it sends as it is goes to the engine, which judges it (a 400 naming the field), and the
 * real-engine test (`tests/plugins/test_blackbox_sdk_every_call_real_ts.py`) proves the engine refuses each such
 * argument given wrong.
 *
 * Usage (inside a namespace only):
 *
 *   { stopped: aSwitch("stopped", options.stopped), values: listsByKey("values", options.values) }
 *
 * WHY: types hold only for a TypeScript caller. A JavaScript caller (OpenClaw's plugin is one) could give a word for a
 * mapping, which `Object.entries` walked letter by letter into `{key: "0", values: "a"}` pairs, or "yes" for a switch,
 * which `=== true` read as false and so sent the opposite of what was meant.
 *
 * @internal
 */
/** `value` as an array of words; a TypeError when it is a word itself, not an array, or holds anything but words. */
export declare function words(name: string, value: unknown): string[];
/** `value` (absent: none), a mapping of a key to its words, as `{key, values}` pairs; a TypeError otherwise. */
export declare function listsByKey(name: string, value: unknown): {
    key: string;
    values: string[];
}[];
/** `value` when it is true or false; a TypeError otherwise (never "yes" read as false). */
export declare function aSwitch(name: string, value: unknown): boolean;
