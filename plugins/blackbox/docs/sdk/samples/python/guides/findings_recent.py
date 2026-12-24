import blackbox

bb = blackbox.connect()

cursor = None
while True:
    page = bb.findings.recent(limit=2, cursor=cursor)
    for finding in page.items:
        print(f"{finding.severity} ({finding.tier}): {finding.title}")
    if not page.next_cursor:
        break
    cursor = page.next_cursor
