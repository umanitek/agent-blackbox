import blackbox

bb = blackbox.connect(as_agent=True)
print("scope:", bb.scope)
verdict = bb.check("bash", {"command": "ls"})
print("decision:", verdict.decision)
