import blackbox

bb = blackbox.connect(as_agent=True)

ask = bb.permissions.request("network-outbound", what="fetch the docs", reason="to read the install guide")
print("asked for:", ask.capability)
print("state:", ask.state)
print("my open asks:", len(bb.permissions.requests().items))
