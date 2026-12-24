import blackbox

bb = blackbox.connect()
print("scope:", bb.scope)
print("protection:", bb.health().state)
