# `not_authorized`

Error class: `NotAuthorized` (Python: `blackbox.errors.NotAuthorized`).

Safe to retry as it is: no.

## What it means

This call needs a credential that this program does not have, or Blackbox no longer accepts its key.

## What to do

If Blackbox restarted, the client already re-read the key once. Otherwise this program is running as code an agent runs, which cannot make this call ([Connect](../connect.md)).
