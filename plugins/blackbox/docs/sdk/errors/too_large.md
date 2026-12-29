# `too_large`

Error class: `TooLarge` (Python: `blackbox.errors.TooLarge`).

Safe to retry as it is: no.

## What it means

What was sent is larger than Blackbox reads.

## What to do

Send less: a shorter command or smaller arguments. A check of a very large action cannot be judged whole.
