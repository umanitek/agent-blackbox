import blackbox

bb = blackbox.connect(as_agent=True)
agent = bb.agent("my-bot")

verdict = agent.check("http", {"url": "https://example.invalid/prices"})
print("decision:", verdict.decision)
