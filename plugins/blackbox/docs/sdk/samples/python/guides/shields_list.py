import blackbox

bb = blackbox.connect()

for shield in bb.shields.list().items:
    state = "on" if shield.enabled else "off"
    action = "blocks" if shield.blocking else "records only"
    print(f"{shield.name}: {state}, {action}")
