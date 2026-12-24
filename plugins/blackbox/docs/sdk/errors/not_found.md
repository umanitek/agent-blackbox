# `not_found`

Error class: `NotFound` (Python: `blackbox.errors.NotFound`).

Safe to retry as it is: no.

## What it means

There is no item with that id (a finding, an approval, an ask).

## What to do

Check the id. Old items may have been removed; read the list again.
