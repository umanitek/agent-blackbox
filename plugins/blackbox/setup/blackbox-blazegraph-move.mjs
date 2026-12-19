#!/usr/bin/env node

// Publishes the node's Blazegraph container again on a listed port (sync/store_port), with the same
// data volume. The container is replaced; its volume is never removed, by any path through this file.
//
//   node blackbox-blazegraph-move.mjs move   <node home> <dkg checkout> <namespace>   with the node stopped
//   node blackbox-blazegraph-move.mjs finish <node home>   complete a move that was cut short or did not succeed
//   node blackbox-blazegraph-move.mjs back   <node home>   undo it for good: only the run that moved it
//                                       (BLACKBOX_STORE_MOVE_RUN, the same in both) when its install is undone
//   node blackbox-blazegraph-move.mjs done   <node home>   the install is kept: remove the old container
//
// A record in the node's home (RECORD) is written before anything changes and stays until `done` or
// `back`. The node's preload runs `finish` at every start, so a move always goes forward from wherever
// a power cut left it. A Docker or provisioner error keeps the record as it is (the node does not
// start, and its service tries again); only a new container proven not to open the old one's data
// volume puts the old one back, `pending`, for the next start to try anew. The old container is set
// aside stopped, never started by Docker, BEFORE anything is decided: the node is only pointed at the
// new one once it answers from the very data volume the old one used. Record counts are told, never
// decided on, so a web page writing to the old port can not keep the store there. What happened is
// kept in LOG, in the node's home.

import { spawn } from 'node:child_process';
import { appendFileSync, chmodSync, closeSync, existsSync, fsyncSync, openSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';   // in every Node.js the DKG node runs on
import { fileURLToPath } from 'node:url';

const RECORD = 'blackbox-store-move.json';
const LOG = 'blackbox-store-move.log';
const LOCK = 'blackbox-store-move.lock';
const PROVISIONER = path.join(path.dirname(fileURLToPath(import.meta.url)), 'blackbox-blazegraph.mjs');
const SAMPLE = 'SELECT ?g ?s ?p ?o WHERE { GRAPH ?g { ?s ?p ?o } } LIMIT 50';
const READY_TIMEOUT_MS = 300_000;   // the first start of the store's JVM can take minutes
const READ_TIMEOUT_MS = 120_000;
const LOCK_TIMEOUT_MS = 600_000;
const GIVE_UP_TRIES = 5;

const [mode, homeText, dkgCheckout, namespace] = process.argv.slice(2);
const home = path.resolve(homeText ?? '');
const configPath = path.join(home, 'config.json');
const recordPath = path.join(home, RECORD);
// Said to the installer, and kept in the node's home: at the node's own start nobody is watching.
function log(message) {
  process.stderr.write(`  ${message}\n`);
  try {
    appendFileSync(path.join(home, LOG), `${new Date().toISOString()} ${message}\n`, { mode: 0o600 });
  } catch {
    // A full disk: what was said stands, and the step after it still runs.
  }
}

function run(command, args, { timeoutMs = 60_000, env = process.env } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], env });
    const out = { stdout: '', stderr: '' };
    child.stdout.on('data', (chunk) => { out.stdout += chunk; });
    child.stderr.on('data', (chunk) => { out.stderr += chunk; });
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.once('error', (error) => { clearTimeout(timer); reject(error); });
    child.once('close', (exitCode) => { clearTimeout(timer); resolve({ ...out, exitCode: exitCode ?? 1 }); });
  });
}

async function docker(...args) {
  const answer = await run('docker', args, { timeoutMs: 120_000 });
  if (answer.exitCode !== 0) throw new Error(`docker ${args[0]} failed: ${answer.stderr.trim().slice(-300)}`);
  return answer.stdout;
}

/** The container *name* as Docker knows it, or null when there is none. Throws when Docker does not answer. */
async function inspect(name) {
  const names = (await docker('ps', '-a', '--format', '{{.Names}}')).split('\n');
  return names.includes(name) ? JSON.parse(await docker('inspect', name))[0] : null;
}

const publishedPort = (container) => Number(Object.values(container?.HostConfig?.PortBindings ?? {}).flat()[0]?.HostPort ?? 0);

/** *text* in *file*, whole or not at all, and still there after a power cut: the folder is flushed too,
 *  or the rename itself may be lost while Docker has already renamed the container. */
function writeWhole(file, text, mode) {
  const written = `${file}.${process.pid}.tmp`;
  writeFileSync(written, text, { mode, flush: true });
  chmodSync(written, mode);
  renameSync(written, file);
  const folder = openSync(path.dirname(file), 'r');
  try {
    fsyncSync(folder);
  } finally {
    closeSync(folder);
  }
}

const saveRecord = (record) => writeWhole(recordPath, `${JSON.stringify(record)}\n`, 0o600);
const readRecord = () => (existsSync(recordPath) ? JSON.parse(readFileSync(recordPath, 'utf8')) : null);

const readConfig = () => JSON.parse(readFileSync(configPath, 'utf8').replace(/^\uFEFF/, ''));

function pointNodeAt(url) {
  const file = realpathSync(configPath);
  const config = readConfig();
  if (config.store.options.url === url) return;
  config.store.options.url = url;
  writeWhole(file, `${JSON.stringify(config, null, 2)}\n`, statSync(file).mode & 0o777);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Wait until no other run of this script works on this home. A database file only for its lock: the
 *  system lets go of it however the process ends, and a lock file of our own would outlive a kill. */
function beAlone() {
  const lock = new DatabaseSync(path.join(home, LOCK), { timeout: LOCK_TIMEOUT_MS });
  lock.exec('BEGIN EXCLUSIVE');
  return lock;
}

const storePorts = createRequire(import.meta.url)(path.join(home, 'blackbox-store-port.cjs'));
for (const listed of storePorts.LISTED_PORTS) storePorts.letFetchReach(listed);

async function read(url, options) {
  const response = await fetch(url, { ...options, signal: AbortSignal.timeout(READ_TIMEOUT_MS) });
  if (!response.ok) throw new Error(`the store answered HTTP ${response.status}`);
  return response.text();
}

/** How many records the store at *url* holds (from its index, no scan), once it answers. */
async function records(url, waitMs = READY_TIMEOUT_MS) {
  const deadline = Date.now() + waitMs;
  for (;;) {
    try {
      const count = /rangeCount="(\d+)"/.exec(await read(`${url}?ESTCARD`))?.[1];
      if (count === undefined) throw new Error('the store did not say how many records it holds');
      return Number(count);
    } catch (error) {
      if (Date.now() > deadline) throw error;
      await sleep(1000);
    }
  }
}

/** The data volume *container* keeps its store in, as `{name, destination}`, or null. */
function dataVolume(container, name) {
  const mount = container?.Mounts?.find((each) => each.Type === 'volume' && each.Name === `${name}-data`);
  return mount ? { name: mount.Name, destination: mount.Destination ?? '' } : null;
}

/** Blackbox's provisioner: the node's container is there and answers, reused or made on *port*. */
async function provision(record, port) {
  const answer = await run(process.execPath, [PROVISIONER, record.checkout, record.namespace, String(port)], { timeoutMs: 420_000,
    env: { ...process.env, BLACKBOX_BLAZEGRAPH_HEAP: record.heap, BLACKBOX_STORE_PORT_PRELOAD: path.join(home, 'blackbox-store-port.cjs') } });
  process.stderr.write(answer.stderr);
  if (answer.exitCode !== 0) throw new Error(`the container could not be started: ${answer.stderr.trim().slice(-200)}`);
  return JSON.parse(answer.stdout);
}

/** Plan the move with the old container serving: which containers and ports, and what the store holds. */
async function plan(record) {
  const oldUrl = readConfig().store.options.url;
  const { containerName: name } = await provision(record, Number(new URL(oldUrl).port));
  const volume = dataVolume(await inspect(name), name);
  if (!volume) {
    saveRecord({ refused: 'volume' });
    throw Object.assign(new Error(`container "${name}" keeps its data outside the volume "${name}-data", so it is not touched`), { refused: true });
  }
  const port = storePorts.firstFreePort(storePorts.LISTED_PORTS);
  if (!port) throw new Error('every listed store port is in use');
  const newUrl = new URL(oldUrl);
  newUrl.port = String(port);
  // The count is only told, never decided on: the old port is open until the container stops, and
  // a web page writing to it must not be able to keep the store there (review 2026-12-18).
  const before = await records(oldUrl, 10_000).catch(() => null);
  const planned = { ...record, name, aside: `${name}-pre-move-${Date.now()}`, oldUrl, newUrl: newUrl.href, volume, held: { records: before } };
  delete planned.pending;
  saveRecord(planned);
  return planned;
}

/** Every step of the move that is still to do, whatever was done before. */
async function forward(record) {
  const port = Number(new URL(record.newUrl).port);
  const container = await inspect(record.name);
  if (container && publishedPort(container) !== port) {
    await docker('stop', '-t', '60', record.name);
    await docker('update', '--restart', 'no', record.name);   // Docker never starts it again by itself
    await docker('rename', record.name, record.aside);
  }
  // Two stores on one volume would damage it.
  for (const name of (await docker('ps', '--filter', `volume=${record.name}-data`, '--format', '{{.Names}}')).split('\n')) {
    if (name && name !== record.name) await docker('stop', '-t', '60', name);
  }
  await provision(record, port);
  // The old container is stopped by now, so nothing can write to it: what decides is that the new
  // one opened the very volume the old one kept its store in (records from before the volume was
  // named in the record: its name only). Then the store is the same, whatever was written before.
  const expected = record.volume ?? { name: `${record.name}-data` };
  const opened = dataVolume(await inspect(record.name), record.name);
  if (!opened || opened.name !== expected.name || (expected.destination && opened.destination !== expected.destination)) {
    throw Object.assign(new Error(`the new container does not open the old one's data volume "${expected.name}"`), { otherRecords: true });
  }
  const now = await records(record.newUrl);   // it answers, on a port no web page can reach
  pointNodeAt(record.newUrl);
  saveRecord({ ...record, switched: true });
  log(`The store is on port ${port}, from the same data volume: ${now} records (${record.held.records ?? 'not counted'} before the move).`);
}

/** The old container is the store again, as before the move. Its record is the caller's to write. */
async function serveFromOld(record) {
  if (!record.name) return;   // nothing was changed yet
  if (record.aside && !await inspect(record.aside)) {
    const now = await inspect(record.name);
    const port = publishedPort(now);
    if (now && port !== Number(new URL(record.oldUrl).port)) {   // the old one is gone: the new one is the store
      const url = new URL(record.oldUrl);
      url.port = String(port);
      pointNodeAt(url.href);
      log(`The old container is gone; the store stays on port ${port}.`);
      return;
    }
  }
  if (record.aside && await inspect(record.aside)) {
    if (await inspect(record.name)) {
      await docker('stop', '-t', '60', record.name);
      await docker('rm', record.name);   // never with its volume (-v)
    }
    await docker('rename', record.aside, record.name);
  }
  await docker('update', '--restart', 'unless-stopped', record.name);
  await docker('start', record.name);
  pointNodeAt(record.oldUrl);
  log(`The store is back on port ${new URL(record.oldUrl).port}.`);
}

/** Bring the move to its end. Throws while Docker or the provisioner fails: the record stays as it is
 *  and the next start goes on from there. Only a new container PROVEN not to open the old one's data
 *  volume puts the old one back (planned anew once): false, and the next start tries again. After
 *  GIVE_UP_TRIES failures in a row the old one serves too, so the node is never kept down for good. */
async function complete(record) {
  for (let recounted = false; ; recounted = true) {
    try {
      await forward(record.held ? record : await plan(record));
      return true;
    } catch (error) {
      if (error.refused) throw error;
      log(`Not moved: ${error.message}`);
      const now = readRecord();
      const tries = (now.tries ?? 0) + 1;
      if (!error.otherRecords && now.held && tries < GIVE_UP_TRIES) {
        saveRecord({ ...now, tries });
        throw error;
      }
      const { held, aside, newUrl, tries: _tries, ...kept } = now;
      await serveFromOld({ aside, ...kept });
      // Said loudly by Blackbox (sync.store_fallback_check): the store is on its old, open port again.
      record = { ...kept, pending: true, servedOld: { at: Date.now(), why: error.message } };
      saveRecord(record);
      if (recounted || !error.otherRecords) return false;
    }
  }
}

/** True while the node's config names a Blazegraph store on a port that is not a listed one. */
function onOldPort() {
  const { backend, options } = readConfig().store ?? {};
  return backend === 'blazegraph' && URL.canParse(options?.url) && !storePorts.LISTED_PORTS.includes(Number(new URL(options.url).port));
}

async function finish() {
  const record = readRecord();
  if (!record || record.refused || record.switched) return;
  if (record.pending && !onOldPort()) rmSync(recordPath, { force: true });   // the person chose another store since
  else await complete(record);
}

async function move() {
  const found = readRecord();
  const unfinished = found && !found.refused && !found.switched;
  if (!onOldPort() && !(unfinished && found.held)) return;
  // What the node's start needs to try again: its service has neither this PATH nor this heap setting.
  const record = { ...(unfinished ? found : { pending: true }), checkout: path.resolve(dkgCheckout), namespace,
    heap: process.env.BLACKBOX_BLAZEGRAPH_HEAP ?? '', path: process.env.PATH, script: fileURLToPath(import.meta.url),
    run: process.env.BLACKBOX_STORE_MOVE_RUN ?? '' };
  saveRecord(record);
  if (!await complete(record)) process.exitCode = 1;
}

/** Undo the move for good: only one this install run made (BLACKBOX_STORE_MOVE_RUN), never an earlier
 *  run's, whose new container the node may already be using. */
async function back() {
  const record = readRecord();
  if (!record || record.refused) return;
  if (!record.run || record.run !== process.env.BLACKBOX_STORE_MOVE_RUN) {
    log('Not undone: this install run did not move the store.');
    return;
  }
  await serveFromOld(record);
  rmSync(recordPath, { force: true });
}

/** Every container set aside for this one, also by a run that was cut short. Their data is in the volume. */
async function done() {
  const record = readRecord();
  if (!record?.switched) return;
  for (const name of (await docker('ps', '-a', '--format', '{{.Names}}')).split('\n')) {
    if (name.startsWith(`${record.name}-pre-move-`)) await docker('rm', name);
  }
  rmSync(recordPath, { force: true });
}

const modes = { move, finish, back, done };
try {
  if (!modes[mode] || !homeText || (mode === 'move' && !(dkgCheckout && namespace))) throw new Error('usage: move <home> <checkout> <namespace> | finish|back|done <home>');
  if (!existsSync(configPath)) throw new Error(`${home} is not a DKG node's home`);
  const lock = beAlone();
  await modes[mode]();
  lock.close();
} catch (error) {
  if (existsSync(configPath)) log(`Not moved: ${error.message}`);
  else process.stderr.write(`Blazegraph port move: ${error.message}\n`);
  process.exit(1);
}
