"""One threat on screen is decided once, on the server (audit/finding_display.py).

Every findings row is served with its key and rank; the dashboard's findings table (index.html, through v1's
``Finding.key`` / ``rank``) groups on what it is served and computes neither itself — its render tests are in
test_blackbox_dashboard_findings_table.py. (The page's own copy of the rule, which this file once ran in node against
the Python port, went with the table's move onto v1, DEC-324.)
"""

from __future__ import annotations

from plugins.blackbox.audit import finding_display, findings


def test_every_findings_row_is_served_with_its_key_and_rank():
    row = findings._flatten_finding_row({"ts": 5, "finding": {"identifier": "ioc:domain:x.example", "severity": "high",
                                                               "category": "ioc", "source": "public"}}, "hermes")
    assert row["display_key"] == finding_display.display_key(row) and row["display_rank"] == 64

