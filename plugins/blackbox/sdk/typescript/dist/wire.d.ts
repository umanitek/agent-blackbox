/**
 * What an answer is on the wire, with no Node in it (the Node transport and a browser's own `fetch` requester
 * both use it): the held status and the answer shape.
 */
/** The status of a change the engine holds for the person (returned, never thrown). */
export declare const HELD = 428;
export interface Answer {
    status: number;
    body: unknown;
    requestId: string;
    /** True when the engine answered a change's FIRST outcome again, for an Idempotency-Key it had seen. */
    replayed?: boolean;
}
