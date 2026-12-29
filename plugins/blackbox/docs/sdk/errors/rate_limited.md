# `rate_limited`

Error class: `RateLimited` (Python: `blackbox.errors.RateLimited`).

Safe to retry as it is: yes.

## What it means

This program sent too many requests in a short time.

## What to do

Wait a moment, then try again. Slow your program down if it keeps happening.
