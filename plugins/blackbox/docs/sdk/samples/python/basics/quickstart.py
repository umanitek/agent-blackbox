import blackbox

bb = blackbox.connect()
verdict = bb.check("bash", {"command": "cat ~/.ssh/id_rsa"})  # asks about it; nothing is run
print(verdict.decision)
for finding in verdict.findings:
    print(f"{finding.severity}: {finding.title}")
