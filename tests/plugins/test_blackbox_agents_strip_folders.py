"""The Connected agents strip resolves each folder its logs name once, not once per row (BB-422).

The open pages ask for it every few seconds; resolved per row, a long log kept the dashboard too busy to answer an agent's hook in time.
"""

from __future__ import annotations

from plugins.blackbox.dashboard.agents_routes import profiles


def test_each_folder_is_resolved_once_however_many_rows_name_it(tmp_path, monkeypatch):
    home, other, link = tmp_path / "home", tmp_path / "other", tmp_path / "link"
    home.mkdir()
    other.mkdir()
    link.symlink_to(home)
    asked, resolve = [], profiles._workspace_key
    monkeypatch.setattr(profiles, "_workspace_key", lambda folder: (asked.append(folder), resolve(folder))[1])
    attached = [{"kind": "hermes", "target": str(home), "action": "already", "protected": True}]
    monkeypatch.setattr(profiles.attach, "is_protected", lambda _row: True)
    audit_rows = [{"framework": "hermes", "workspace": str(folder)} for folder in (home, other, link)] * 200
    findings = [{"framework": "hermes", "finding": {"workspace": str(link)}}] * 300 + [{"framework": "hermes", "workspace": ["odd"]}] * 5

    state = profiles._profile_activity_state(attached, audit_rows, findings)

    assert state == {("hermes", resolve(str(home))): {"is_active": True, "findings": 300}}   # a link counts for the folder it leads to
    assert len(asked) <= 5, f"{len(asked)} lookups for 4 folders"
