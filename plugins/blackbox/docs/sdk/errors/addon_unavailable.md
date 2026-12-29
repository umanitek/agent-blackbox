# `addon_unavailable`

Error class: `EngineError` (Python: `blackbox.errors.EngineError`).

Safe to retry as it is: no. A change may have been partly made before the add-on failed, so read first.

## What it means

An add-on installed beside Blackbox serves this addition (`shields.addition` or `shields.change_addition`), and it
did not answer as it promised: it failed, answered something other than its record, answered more than about 1 MiB,
or took longer than the engine waits. Blackbox itself is fine, and every other route still answers.

## What to do

Read the addition again, or the state it changes, before you send a change again. If it keeps failing, update the
add-on, or tell whoever makes it. Long work is a job the add-on starts and you follow, never one call.
