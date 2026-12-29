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

import { EngineConnectionLost, EngineNotRunning, EngineTimeout } from "./errors.ts";
import { decodeEvent } from "./generated/decode.ts";
import type * as m from "./generated/models.ts";
import { makePage, op, type Page, type Requester } from "./namespaces.ts";

const PATH = op("events.read").path;   // from the generated route table (S1)
export const MAX_WAIT_SECONDS = 25;
const AWAY_PAUSE_MS = 1000;

export interface StreamOptions {
  cursor?: string | null;
  kinds?: string[];
  /** Seconds the engine may hold each poll waiting for the next event (at most 25). */
  wait?: number;
}

/** What an events page says when asked to page itself: the log never ends, so its cursor is followed by a stream. */
const FOLLOW_EVENTS = "the event log never ends: follow it with bb.events.stream({ cursor }), or ask "
  + "bb.events.read({ cursor: page.nextCursor })";

interface Timed extends Requester { readonly options: { timeoutMs: number } }

function query(cursor: string | null | undefined, kinds: string[] | undefined, wait: number): Record<string, string> {
  const values: Record<string, string> = { wait: String(wait) };
  if (cursor) values.cursor = cursor;
  if (kinds?.length) values.kinds = kinds.join(",");
  return values;
}

async function page(c: Timed, cursor: string | null | undefined, kinds: string[] | undefined, wait: number): Promise<Page<m.Event>> {
  const answer = await c.request("GET", PATH, { query: query(cursor, kinds, wait), timeoutMs: wait * 1000 + c.options.timeoutMs });
  const body = (answer.body ?? {}) as { items?: unknown[]; next_cursor?: string | null };
  const items = (Array.isArray(body.items) ? body.items : []).map(decodeEvent);   // decoded, never cast (S2)
  return makePage(items, body.next_cursor ?? null, null, undefined, FOLLOW_EVENTS);   // events have no total
}

/** An endless, resumable async iterable of events. */
export class EventStream implements AsyncIterable<m.Event> {
  cursor: string | null;
  #closed = false;
  readonly #wait: number;

  constructor(private readonly c: Timed, options: StreamOptions) {
    this.cursor = options.cursor ?? null;
    this.#wait = Math.max(0, Math.min(options.wait ?? MAX_WAIT_SECONDS, MAX_WAIT_SECONDS));
    this.kinds = options.kinds;
  }

  private readonly kinds: string[] | undefined;

  /** End the stream (after the poll in flight, at most `wait` seconds). */
  close(): void { this.#closed = true; }
  get closed(): boolean { return this.#closed; }

  async *[Symbol.asyncIterator](): AsyncIterator<m.Event> {
    while (!this.#closed) {
      let next: Page<m.Event>;
      try { next = await page(this.c, this.cursor, this.kinds, this.#wait); }
      catch (error) {
        if (!(error instanceof EngineNotRunning) && !(error instanceof EngineTimeout) && !(error instanceof EngineConnectionLost)) throw error;
        await new Promise((done) => setTimeout(done, AWAY_PAUSE_MS));   // the engine is away: ask again, same cursor
        continue;
      }
      for (const event of next.items) {
        this.cursor = event.cursor;
        yield event;
        if (this.#closed) return;
      }
      this.cursor = next.nextCursor ?? this.cursor;
    }
  }
}

/** Events of one kind handed to a function. A gap goes to the handler when it listens to "gap" or "*";
 * otherwise it is kept in `gaps` and warned about — never dropped.
 *
 * A stream error that is not "the engine is away" (the key refused, an engine too old, an event that can not be
 * decoded) ends the subscription only: it is kept in `error`, warned about once, and `done` still resolves.
 * WHY: nothing has to await `done`, and Node exits on an unhandled rejection, so a rejecting `done` would let one
 * subscription stop the app that made it (the Python client's thread logs and ends the same way). */
export class Subscription {
  readonly gaps: m.Event[] = [];
  readonly done: Promise<void>;
  /** The error that ended the subscription, or `null` while it runs or after `cancel()`. */
  error: Error | null = null;

  constructor(private readonly stream: EventStream, readonly kind: string, private readonly handler: (event: m.Event) => unknown) {
    this.done = this.run();
  }

  get cursor(): string | null { return this.stream.cursor; }
  cancel(): void { this.stream.close(); }

  private async run(): Promise<void> {
    try {
      for await (const event of this.stream) await this.deliver(event);
    } catch (error) {
      this.error = error instanceof Error ? error : new Error(String(error));
      console.warn(`blackbox: the events subscription for "${this.kind}" ended at ${this.cursor ?? "the start"}:`, this.error);
    }
  }

  private async deliver(event: m.Event): Promise<void> {
    if (this.kind === event.kind || this.kind === "*") {
      try { await this.handler(event); }
      catch (error) { console.error(`blackbox: an events handler failed on ${event.kind} ${event.cursor}:`, error); }
    } else if (event.kind === "gap") {
      this.gaps.push(event);
      console.warn(`blackbox: events from ${event.gap_from} to ${event.gap_to} can no longer be read`);
    }
  }
}

export class Events {
  constructor(private readonly c: Timed) {}

  /** One page after `cursor` (none: the oldest kept; "now": only what comes next). Throws when the engine is away. */
  read(options: StreamOptions = {}): Promise<Page<m.Event>> {
    return page(this.c, options.cursor, options.kinds, Math.min(options.wait ?? 0, MAX_WAIT_SECONDS));
  }

  /** Every event after `cursor`, forever (iterate it; `close()` ends it). */
  stream(options: StreamOptions = {}): EventStream { return new EventStream(this.c, options); }

  /** Call `handler` with every event of `kind` ("*": all) from `cursor` on ("now" by default). */
  on(kind: string, handler: (event: m.Event) => unknown, options: Omit<StreamOptions, "kinds"> = {}): Subscription {
    const stream = new EventStream(this.c, { ...options, cursor: options.cursor === undefined ? "now" : options.cursor,
                                             kinds: kind === "*" ? undefined : [kind] });
    return new Subscription(stream, kind, handler);
  }
}
