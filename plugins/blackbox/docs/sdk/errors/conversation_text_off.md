# `conversation_text_off`

Error class: `ScopeRefused` (Python: `blackbox.errors.ScopeRefused`).

Safe to retry as it is: no.

## What it means

The person has not allowed this program to read conversation text: their messages, the agent's replies and the tool output around a finding. The person's conversation-text setting decides who may read it.

## What to do

Read the finding without its conversation (leave `conversation` off). Only the person can allow more, in Blackbox's settings; it is their choice about their own words, so do not ask your users to turn it on just to make an error go away.
