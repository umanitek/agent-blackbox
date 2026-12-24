# Versions, changes and deprecation

## The API

- The API's version is in its path: `/api/v1`.
- Inside v1, changes only ever add things: new operations, new optional fields, new event kinds.
  Nothing you use is removed or changed under you.
- A change that would break you becomes `/api/v2`. When that happens, v1 keeps working for at
  least two more Blackbox minor releases, and both are documented side by side.
- Your client keeps any field it does not know yet, so an older client keeps working with a
  newer Blackbox.

## The clients

- The Python package (`agent-blackbox`) and the TypeScript package (`@umanitek/blackbox`) use
  semantic versioning: a major version for a breaking change, a minor one for new features, a
  patch for fixes.
- Each release says the oldest Blackbox it works with. `connect()` checks it and tells you in
  plain words when Blackbox is too old ([`engine_too_old`](errors/engine_too_old.md)).
- Neither package is published to PyPI or npm yet. Install them from the folder Blackbox installs, or from the
  Blackbox repository (see the [Quickstart](quickstart.md#1-install)).

## Deprecation

Before anything is removed, it is marked as deprecated, at least one minor release ahead:

- in the API contract (`deprecated: true` in `openapi.json`);
- in the client, as a warning that names what to use instead;
- in the changelog.

## The changelog

[The SDK changelog](../../sdk/CHANGELOG.md) lists every change to the API and the clients,
newest first.
