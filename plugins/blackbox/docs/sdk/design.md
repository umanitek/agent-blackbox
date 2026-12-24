# How the Blackbox SDK is designed, and how it compares

This page compares the SDK with the client libraries of Docker, Stripe, Kubernetes, Tailscale and Ollama.
It describes the SDK as it ships with Blackbox.

Blackbox runs on your machine as a small local service, the **engine**. It watches what AI agents do, judges each action against threat intelligence, and keeps a record. The **SDK** is the client library (Python and TypeScript) your own program uses to talk to that engine.

Many good tools work this way: Docker has a local engine, Tailscale a local daemon, and Ollama a local model server. We studied how their client libraries are built, along with two of the most respected SDKs anywhere, Stripe and the Kubernetes client. We kept what works and changed what does not fit a security product. This page explains the result in plain words.

---

## 1. The engine and the SDK: who does what

Think of the engine as the guard and the SDK as the phone line to it.

- **The engine decides.** Whether an action is allowed, who is asking, what a caller may see, and whether a change needs the person's yes: all of that is decided inside the engine, on every request. The SDK never makes a security decision the engine has not made.
- **The SDK finds, proves and asks.** It finds the engine on this machine, checks that it really is the engine, sends your request, and gives you back typed answers and clear errors.
- **Protection does not depend on your program.** Blackbox protects agents through its own hooks and sandbox. When your program calls `check()`, that is an extra, cooperative check for actions your own code is about to take. It is not the boundary itself.

So when you design with the SDK, ask "what will the engine say?", not "what will the library allow?".

---

## 2. What we follow from the industry standard

These are the habits the best SDKs share, and the Blackbox SDK has them too.

**One import, resources as namespaces.** Like Stripe's and Docker's clients, you make one client and reach everything through it: `bb.findings`, `bb.settings`, `bb.events`, `bb.agents`, `bb.shields`. The same names exist in Python and TypeScript.

**A versioned API in the path.** Like Docker's engine, the API lives under a version in the URL, `/api/v1`. Inside v1, changes only ever add things: new operations, new optional fields, new event kinds. Anything that would break you becomes v2, and v1 keeps working for at least two engine minor releases. The client checks at connect time that the engine is new enough, and says so in plain words if it is not.

**A contract first, then code.** Like the Kubernetes client and Stripe's SDKs, the clients are built from a published OpenAPI document. On our side the engine's own route table produces that document, and the same table produces the models in both languages. Fields the client does not know yet are kept for you rather than dropped, so an older client keeps working with a newer engine.

**One error family with stable codes.** Like Stripe's, every error has a stable `code` you can branch on, a human `message`, a `request_id` to quote when you ask for help, a `retryable` flag, and a `doc_url` that explains the code. The classes form one family, so you can catch broadly (`EngineUnavailable`) or narrowly (`NotFound`).

**Cursor pages.** Like Stripe and Kubernetes, long lists come back a page at a time, with a cursor for the next page.

**Sensible timeouts and careful retries.** Every request has a timeout (5 seconds by default, since the engine is on the same machine). Reads are retried a few times with growing pauses when the engine is restarting or busy. Changes are never retried for you, so nothing is ever applied twice by accident.

**Sync and async.** Python has a normal client and an `AsyncClient` with the same shape. TypeScript is promise-based throughout.

**A changelog and a written policy.** Every change to the API and the clients is listed, newest first, with the versioning and deprecation rules at the top.

---

## 3. Where we go further, and why

A security engine has a harder job than a container engine or a model server: the programs talking to it may include the very agents it is watching. That changed several designs.

### The client proves the engine before it trusts it

Most local SDKs trust whatever answers on the expected socket or port. Ours does not. Before your program sends anything secret, the engine must answer a fresh challenge on the same connection, signed for the engine your machine recorded. A program that grabbed the port, or took it after you connected, never sees your credential. The secret key itself never travels at all: only a value derived from it is sent.

### The engine decides who is asking, not the caller

Docker treats anyone who can open its socket as all-powerful. The Tailscale daemon splits callers into those who may change things and those who may only read. Blackbox goes one step further, with three kinds of caller:

- **The owner**: your own programs, holding the key the engine wrote in your home folder. They can read everything and make changes.
- **An agent**: a program the engine recognises as running inside an AI agent's session. It can check its own actions, read its own findings and ask for a permission. It can never change Blackbox.
- **Anyone else**: can ask whether the engine is running, request a check, and read the threat graph's status.

The engine works out the caller's kind from the connection on every request. A name the caller gives about itself does not count.

### Turning protection down waits for the person

Some changes make the machine less protected, such as loosening a permission or stopping a shield. For these the engine does not simply say yes or no: it holds the change and asks the person. The SDK gives you this as a normal result, a `Change` that is either applied or held, with `wait()` to wait for the answer. It is not an error to catch. An approval covers that exact change and nothing else.

### Fail-open, done precisely

If Blackbox breaks, your work should not stop. So `check()` never throws because of the engine, and it is precise about what kind of trouble it hit:

- **Nothing is listening:** it does what you chose, by default allow.
- **Still starting:** does what you chose.
- **The engine was reached but gave no proper verdict** (late, broken, or cut off): it blocks. A guard that was reached and went quiet is not a guard saying yes.

`connect()` never fails just because the engine is not running yet. The client reports `running = False` and connects on your next call.

### Events never disappear quietly

The event stream is ordered and resumable: keep the cursor of the last event you handled, and start again from it, even after the engine restarts. If some events can no longer be read (the engine kept only the newest, or its log was reset), you get exactly one `gap` event that says what was lost. Kubernetes asks you to start over when this happens, and many tools say nothing. Blackbox always tells you.

### Test engines in both languages, held to one test suite

Stripe offers a mock server. Most others leave you to fake the engine yourself. The Blackbox SDK ships a **FakeEngine** in Python and in TypeScript. It speaks the real contract, enforces the same caller rules, holds changes until you approve or deny them, produces gaps, can fail on purpose, and can even pretend to be an impostor so you can test your error handling. One shared test suite runs both clients against both fakes, so they behave the same.

### Help pages that work offline

Every error's `doc_url` points to a page served by your own engine, so the explanation is there even with no internet.

### No dependencies

The Python client uses only the standard library, and the TypeScript client only Node's built-ins. For a security product, every dependency left out is one less thing to trust.

---

## 4. Side by side

| | Docker | Tailscale (local API) | Kubernetes (Python) | Stripe | Ollama | Blackbox |
|---|---|---|---|---|---|---|
| Where the engine is | a local socket | a local socket (a port on some Macs) | a remote cluster | a cloud API | a local port | a local port, 127.0.0.1 only |
| How the client is trusted | access to the socket | the operating system says who is calling | a token or certificate | a secret key | no check | the engine decides: owner, agent or anyone else |
| How the engine is trusted | not checked | partly, on some Macs | TLS certificate | TLS certificate | not checked | signed challenge on every connection |
| Versions | in the path, negotiated | unstable by design | follows the cluster version | dated versions | stable, informal | in the path, additive only, minimum checked |
| Errors | status and message | a few typed errors | status and body | stable codes, help links | status and message | stable codes, help links, retryable flag |
| Long lists | no paging | no paging | cursor pages | cursor pages, automatic paging | no paging | cursor pages, automatic paging |
| Events | a stream, no resume | a stream | watch, restart when too old | webhooks | streamed replies | resumable, gaps always said |
| Test engine | none | none | none | a mock server | none | a fake engine in both languages |

---

## 5. How to think about it when you build

The guides show each of these in code: [Connect](connect.md), [Check an action](check-an-action.md),
[Permissions and approvals](permissions.md), [Follow events](events.md), [Test your code](testing.md) and
[Security notes](security.md).

- **Ask the engine; do not guess.** If you need to know whether something is allowed, call `check()` or read the state. Do not copy rules into your own code.
- **Expect "held".** Any change that turns protection down may come back held for the person. Show that to your user and `wait()`, or come back later.
- **Choose your fail mode on purpose.** Allow-when-absent suits most tools. A program that must never act unprotected should pass `on_unavailable="block"`.
- **Keep your cursor.** If you follow events, save the last cursor you handled. Treat a `gap` as "refresh what you show".
- **Branch on `code`, show `message`, log `request_id`.** Codes are stable across versions; messages are for people.
- **Test against the FakeEngine.** It needs no Blackbox install, and it speaks the real contract and caller rules. Read [what it does not do](testing.md#what-the-test-engine-does-not-do) before you rely on it for more.

---

## 6. What came after the comparison

The first comparison found six things the best SDKs have that this one did not. All six are in it now:

- automatic paging: `page.iter_all()` (`page.iterAll()`) reads every page for you;
- the engine's "try again in N seconds" hint (`Retry-After`) is honoured, within the read's retry budget
  ([Connect](connect.md#options));
- `bb.jobs.wait()` follows a long job to its end, with its progress
  ([The threat graph](settings.md#the-threat-graph));
- an idempotency key, so a change that may or may not have applied can be sent again safely
  ([Sending a change again](permissions.md#sending-a-change-again));
- an error names the field it is about (`param`);
- every request names its client and version (the `Blackbox-Client` header, [Connect](connect.md)).

The changelog lists each change as it lands.

---

*Studied, not copied.* The design comparisons on this page come from reading the open-source code and public documentation of Docker (Apache-2.0), Tailscale (BSD-3-Clause), the Kubernetes Python client (Apache-2.0), Stripe's SDKs (MIT), 1Password's SDKs (MIT) and the Ollama clients (MIT). No code from any of them is in Blackbox.
