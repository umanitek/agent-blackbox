/**
 * `bb.events`: what happens in the engine, in order, resumable, with every loss said out loud (design §5.4)
 * — the same as the Python client's `events`.
 *
 *   const stream = bb.events.stream({ cursor: saved });
 *   for await (const event of stream) { handle(event); saved = stream.cursor; }   // stream.close() ends it
 *   const sub = bb.events.on("finding", (event) => console.log(event.ref));        // sub.cursor, sub.gaps, sub.error, sub.cancel()
 *   await bb.events.read({ cursor: "now" });                                       // one page; "now": only what comes next
 *
 * A cursor is `<epoch>.<seq>`. When events behind it can no longer be read (trimmed, or the log was reset),
 * the next page starts with ONE `gap` event (`gap_from`, `gap_to`): never a silent loss. A stream
 * hands it to you; a subscription calls its handler for it when it listens to "gap" or "*", and otherwise
 * keeps it in `gaps` and warns. While the engine is away a stream waits and resumes from the same cursor.
 */
import type * as m from "./generated/models.ts";
import { type Page, type Requester } from "./namespaces.ts";
export declare const MAX_WAIT_SECONDS = 25;
export interface StreamOptions {
    cursor?: string | null;
    kinds?: string[];
    /** Seconds the engine may hold each poll waiting for the next event (at most 25). */
    wait?: number;
}
interface Timed extends Requester {
    readonly options: {
        timeoutMs: number;
    };
}
/** An endless, resumable async iterable of events. */
export declare class EventStream implements AsyncIterable<m.Event> {
    #private;
    private readonly c;
    cursor: string | null;
    constructor(c: Timed, options: StreamOptions);
    private readonly kinds;
    /** End the stream (after the poll in flight, at most `wait` seconds). */
    close(): void;
    get closed(): boolean;
    [Symbol.asyncIterator](): AsyncIterator<m.Event>;
}
/** Events of one kind handed to a function. A gap goes to the handler when it listens to "gap" or "*";
 * otherwise it is kept in `gaps` and warned about — never dropped.
 *
 * A stream error that is not "the engine is away" (the key refused, an engine too old, an event that can not be
 * decoded) ends the subscription only: it is kept in `error`, warned about once, and `done` still resolves.
 * WHY: nothing has to await `done`, and Node exits on an unhandled rejection, so a rejecting `done` would let one
 * subscription stop the app that made it (the Python client's thread logs and ends the same way). */
export declare class Subscription {
    private readonly stream;
    readonly kind: string;
    private readonly handler;
    readonly gaps: m.Event[];
    readonly done: Promise<void>;
    /** The error that ended the subscription, or `null` while it runs or after `cancel()`. */
    error: Error | null;
    constructor(stream: EventStream, kind: string, handler: (event: m.Event) => unknown);
    get cursor(): string | null;
    cancel(): void;
    private run;
    private deliver;
}
export declare class Events {
    private readonly c;
    constructor(c: Timed);
    /** One page after `cursor` (none: the oldest kept; "now": only what comes next). Throws when the engine is away. */
    read(options?: StreamOptions): Promise<Page<m.Event>>;
    /** Every event after `cursor`, forever (iterate it; `close()` ends it). */
    stream(options?: StreamOptions): EventStream;
    /** Call `handler` with every event of `kind` ("*": all) from `cursor` on ("now" by default). */
    on(kind: string, handler: (event: m.Event) => unknown, options?: Omit<StreamOptions, "kinds">): Subscription;
}
export {};
