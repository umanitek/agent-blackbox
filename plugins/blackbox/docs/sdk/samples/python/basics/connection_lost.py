import blackbox

bb = blackbox.connect(as_agent=True)
verdict = bb.check("bash", {"command": "ls"})
print("decision:", verdict.decision)
print("checked:", "yes" if verdict.checked else "no", "-", verdict.reason)
