import blackbox

bb = blackbox.connect(as_agent=True)

ask = bb.permissions.asks.request("open-apps", what="open report.pdf, so you can read the result")
print("asked for:", ask.capability)
print("state:", ask.state)
print("my open asks:", len(bb.permissions.asks.list().items))
