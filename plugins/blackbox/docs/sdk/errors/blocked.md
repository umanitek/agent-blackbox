# `blocked`

Error class: `Blocked` (Python: `blackbox.errors.Blocked`).

## What it means

A function guarded with `agent.guard` was refused before it ran. The verdict on the error says why. The client raises this itself; Blackbox never sends it.

## What to do

Do not run the action. Show the person the error's message ([Protect your own agent](../protect-your-agent.md)).
