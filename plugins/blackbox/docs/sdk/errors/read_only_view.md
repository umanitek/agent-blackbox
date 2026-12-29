# `read_only_view`

Error class: `ScopeRefused` (Python: `blackbox.errors.ScopeRefused`).

Safe to retry as it is: no.

## What it means

The request came through the dashboard's read-only view: a view that shows what Blackbox sees to people who are not the person who runs it (a demo, for example). That view reads a few screens, with no folder, command or other private detail in them, and it can never change anything, answer a held change or approve one.

## What to do

Open the dashboard on the machine itself (http://127.0.0.1:9700) to change settings. Nothing in the read-only view can lift this.
