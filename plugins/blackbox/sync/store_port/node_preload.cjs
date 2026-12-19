'use strict';
// Keeps the DKG node's store on its listed port, and lets the node reach it there. Written into the
// node's home by Blackbox; plugins/blackbox/sync/store_port/port.py describes it.
//
// THE NODE DOES NOT START, or says it cannot reach its store? Run the NEWEST Blackbox installer once.
// The node has to be started with this file named in NODE_OPTIONS, and an older installer leaves it out.
//
// Every Node program the node's service starts loads this file. It acts only in the process that
// runs the store, and takes itself out of what that process's children inherit. It changes nothing
// but that process's requests to http://127.0.0.1:<the store's port>. Where it cannot do its part,
// the node does not start. Blackbox's own Blazegraph script uses the functions it exports.

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');

const BLOCKED_PORTS = /*BLOCKED_PORTS*/[];
const STORE_PROCESSES = ['daemon-worker', 'daemon-foreground-worker'];   // dkg's own command names
const CONFIG = path.join(__dirname, 'config.json');   // this file sits in the node's home
const CONNECT_TIMEOUT_MS = 10_000;
// A name that never resolves: if Node ever ignored our connector, the request fails.
const STAND_IN_ORIGIN = 'http://blackbox-store.invalid';

function leaveChildrenAlone() {
  const quoted = '"' + __filename.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  const options = [`--require=${quoted}`, `--require=${__filename}`]
    .reduce((rest, own) => rest.split(own).join(''), process.env.NODE_OPTIONS ?? '').trim();
  if (options) process.env.NODE_OPTIONS = options;
  else delete process.env.NODE_OPTIONS;
}

/** The first of *ports* nothing listens on, or null. */
function firstFreePort(ports) {
  const probe = `const net = require('node:net');
    const next = ([port, ...rest]) => port && net.createServer().once('error', () => next(rest))
      .listen(Number(port), '127.0.0.1', () => { console.log(port); process.exit(0); });
    next(process.argv.slice(1));`;
  const answer = execFileSync(process.execPath, ['-e', probe, ...ports.map(String)], { encoding: 'utf8', timeout: 30_000 });
  return Number(answer.trim()) || null;
}

/** True when what listens on *port* is this node's own store, left from its last run: the node stops
 *  that one itself, so the port is kept. Told by the store's command line, which names both. */
function ownStoreHolds(port, store) {
  const data = store.options?.location?.trim() || path.join(__dirname, 'oxigraph-data');
  const running = execFileSync('ps', ['-axww', '-o', 'command='], { encoding: 'utf8', timeout: 30_000, maxBuffer: 64 * 1024 * 1024 });
  return running.split('\n').some((line) => `${line} `.includes(` --location ${data} `)
    && `${line} `.includes(` --bind 127.0.0.1:${port} `));
}

/** Complete a move of the Blazegraph container that was cut short or did not succeed
 *  (blackbox-blazegraph-move.mjs), before the node reads its config. Throws while Docker does not
 *  answer: the service tries again. A `pending` move has the old container serving as before. */
function finishContainerMove() {
  const record = path.join(__dirname, 'blackbox-store-move.json');
  if (!fs.existsSync(record)) return;
  const { script, switched, pending, path: PATH } = JSON.parse(fs.readFileSync(record, 'utf8'));
  if (!script || switched || (pending && !fs.existsSync(script))) return;
  execFileSync(process.execPath, [script, 'finish', __dirname],
    { env: { ...process.env, PATH: PATH || process.env.PATH }, stdio: ['ignore', 'ignore', 'inherit'], timeout: 900_000 });
}

/** The listed port a Blazegraph container on this computer is published on, or null. */
function blazegraphPort(store) {
  try {
    const url = new URL(store.options.url);
    return url.hostname === '127.0.0.1' && BLOCKED_PORTS.includes(Number(url.port)) ? Number(url.port) : null;
  } catch {
    return null;
  }
}

/** The listed port the node's store is on. The node's own store is put on one first, in the config:
 *  from an ordinary port, or from a listed one another program has taken. null: nothing to reach. */
function closedStorePort() {
  finishContainerMove();
  const config = JSON.parse(fs.readFileSync(CONFIG, 'utf8').replace(/^\uFEFF/, ''));
  const store = config?.store;
  if (store?.backend === 'blazegraph') return blazegraphPort(store);
  if (store?.backend !== 'oxigraph-server') return null;
  const now = store.options?.port;
  if (BLOCKED_PORTS.includes(now) && (firstFreePort([now]) || ownStoreHolds(now, store))) return now;
  const port = firstFreePort(BLOCKED_PORTS);
  if (port === null) throw new Error(`ports ${BLOCKED_PORTS.join(', ')} are all in use`);
  store.options = { ...store.options, port };
  const target = fs.realpathSync(CONFIG);
  const written = `${target}.${process.pid}.tmp`;
  fs.writeFileSync(written, JSON.stringify(config, null, 2) + '\n', { mode: fs.statSync(target).mode & 0o777 });
  fs.renameSync(written, target);
  return port;
}

function connectTo(port) {
  return (_options, callback) => {
    const socket = net.connect({ host: '127.0.0.1', port });
    socket.setNoDelay(true);
    const timer = setTimeout(() => {
      socket.destroy(Object.assign(new Error('store connect timeout'), { code: 'UND_ERR_CONNECT_TIMEOUT' }));
    }, CONNECT_TIMEOUT_MS);
    let settled = false;
    const settle = (error) => {
      clearTimeout(timer);
      if (settled) return;
      settled = true;
      if (error) callback(error, null);
      else callback(null, socket);
    };
    socket.once('connect', () => settle(null));
    socket.once('error', settle);
    return socket;
  };
}

function storeDispatcher(port) {
  void new Request('http://127.0.0.1/');   // loads Node's fetch, which creates its dispatcher
  // The newest first: Node 26 keeps the older name for older callers.
  const current = ['undici.globalDispatcher.2', 'undici.globalDispatcher.1']
    .map((name) => globalThis[Symbol.for(name)])
    .find((found) => typeof found?.dispatch === 'function');
  // The plain Agent class, whatever was set over it (a proxy agent is not for a loopback store).
  for (let type = current?.constructor; typeof type === 'function'; type = Object.getPrototypeOf(type)) {
    if (type.name === 'Agent') return new type({ connect: connectTo(port) });
  }
  throw new Error(`Blackbox cannot reach the store's port with Node.js ${process.version}`);
}

function pathInStore(input, port) {
  let url;
  try {
    url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
  } catch {
    return null;
  }
  const inStore = url.protocol === 'http:' && url.hostname === '127.0.0.1' && Number(url.port) === port;
  return inStore ? url.pathname + url.search : null;
}

/** Sends this process's fetch requests for http://127.0.0.1:<port> through Blackbox's connector.
 *  Throws when it cannot: call it before anything else changes Node's fetch. */
function letFetchReach(port) {
  const plainFetch = globalThis.fetch;
  // WHY now and not at the first request: the node wraps Node's global dispatcher (its HTTP hardening)
  // before it asks its store, and on Node 22 that wrap is no Agent to build ours from
  // (BB-LINUX-PENDING-fd1749). Here, at load, the dispatcher is still Node's own.
  const dispatcher = storeDispatcher(port);
  globalThis.fetch = function fetch(input, init) {
    const target = pathInStore(input, port);
    if (target === null) return plainFetch.apply(this, arguments);
    const url = STAND_IN_ORIGIN + target;
    return plainFetch(input instanceof Request ? new Request(url, input) : url, { ...init, dispatcher });
  };
}

module.exports = { LISTED_PORTS: BLOCKED_PORTS, firstFreePort, letFetchReach };

// Windows keeps its store where it is: nothing there starts the node with this file every time.
if (process.platform !== 'win32' && STORE_PROCESSES.includes(process.argv[2])) {
  leaveChildrenAlone();
  const refuseToStart = (why) => {
    process.stderr.write(`[blackbox] DKG node not started: ${why}.\n`);
    process.exit(78);   // EX_CONFIG
  };
  let port = null;
  try {
    port = closedStorePort();
  } catch (error) {
    refuseToStart(`its store could not be put on one of its listed ports (${error.message})`);
  }
  try {
    if (port !== null) letFetchReach(port);
  } catch (error) {
    // WHY refuse: the node would start, fail every store request and wait out its readiness check silently.
    refuseToStart(error.message);
  }
}
