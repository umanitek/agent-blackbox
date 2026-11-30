"""A shield's refusal is introduced by the shield's own protection, not as self-protection (FIX-0589).

``curl https://example.com`` under agent network lockdown was refused with "it was refused by
Blackbox's self-protection: … network:agent-lockdown": the finding was right, the headline named
the wrong protection. Every custom finding a shield claims is now named by that shield.
"""

from __future__ import annotations

from plugins.blackbox.detection import Finding
from plugins.blackbox.guard import reporting

LOCKDOWN = Finding(identifier="network:agent-lockdown", category="network", severity="critical",
                   title="Network Shield: example.com is not on the hosts AI agents may reach (agent network lockdown)",
                   tool_name="terminal", matched="example.com", evidence="example.com", source="custom")


def test_a_lockdown_refusal_names_network_shields_lockdown():
    message = reporting.blackbox_block_message([LOCKDOWN])
    assert message.startswith("Blackbox blocked this tool call — it was refused by Network Shield's agent network lockdown:")
    assert "self-protection" not in message.splitlines()[0]
