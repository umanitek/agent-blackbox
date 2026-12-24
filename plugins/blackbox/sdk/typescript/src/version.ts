/** This client's version (package.json's; a test keeps the two equal), and how it names itself to the engine on every
 * request: `blackbox-client` (`ts/<version>`) is what the engine reads and records; `user-agent` (`blackbox-ts/<version>`)
 * is the same for any HTTP tool between. */
export const VERSION = "0.1.0";
export const CLIENT_HEADERS: Readonly<Record<string, string>> = { "blackbox-client": `ts/${VERSION}`, "user-agent": `blackbox-ts/${VERSION}` };
