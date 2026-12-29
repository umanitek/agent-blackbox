# `agent_cannot_change`

Error class: `ScopeRefused` (Python: `blackbox.errors.ScopeRefused`).

Safe to retry as it is: no.

## What it means

Code an agent runs tried to change something. Agent scope can never change anything, so an agent cannot loosen its own rules.

## What to do

Ask for the permission instead (`bb.permissions.asks.request(...)`); the person decides.
