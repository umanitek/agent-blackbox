# `engine_unavailable`

Error class: `EngineUnavailable` (Python: `blackbox.errors.EngineUnavailable`).

Safe to retry as it is: yes.

## What it means

Blackbox could not be used just now. This is the general form; most of the time you get one of the more exact errors below.

## What to do

Wait a moment and try again. If it keeps happening, check that Blackbox is running (`blackbox status`).
