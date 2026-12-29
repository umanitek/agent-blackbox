from pathlib import Path

import blackbox

SAVED = Path("events.cursor")

bb = blackbox.connect()
cursor = SAVED.read_text(encoding="utf-8-sig").strip() if SAVED.exists() else None

stream = bb.events.stream(cursor=cursor)
for count, event in enumerate(stream, start=1):
    if event.kind == "gap":
        print("Some events were missed while this program was away.")
    else:
        print(f"{event.kind}: {event.summary}")
    SAVED.write_text(event.cursor, encoding="utf-8")
    if count == 3:
        stream.close()
