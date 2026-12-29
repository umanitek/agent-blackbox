# `query_limit`

Error class: `InvalidRequest` (Python: `blackbox.errors.InvalidRequest`).

Safe to retry as it is: no.

## What it means

The request asked for more than Blackbox answers at once (too many items, or too wide a search).

## What to do

Ask for less: a smaller `limit`, then follow `next_cursor` page by page.
