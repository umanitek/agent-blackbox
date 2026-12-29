import blackbox

bb = blackbox.connect()

for agent in bb.agents.list().items:
    print(f"{agent.name}: {'protected' if agent.protected else 'not protected'}")
for session in bb.agents.sessions.list().items:
    print(f"running now: {session.agent} in {session.project}")
for row in bb.agents.coverage().items:
    print(f"{row.name} hooks: {row.state}")
