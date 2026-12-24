import blackbox

bb = blackbox.connect(as_agent=True)
if not bb.running:
    print("Blackbox is not running.")
print("protection:", bb.health().state)

verdict = bb.check("bash", {"command": "ls"})
print("decision:", verdict.decision, "(checked)" if verdict.checked else "(not checked)")

strict = bb.check("bash", {"command": "ls"}, on_unavailable="block")
print("fail-closed decision:", strict.decision)
