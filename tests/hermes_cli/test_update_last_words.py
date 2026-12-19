"""An update ends by naming every plugin it turned off or back on (FIX-1006)."""
from __future__ import annotations

import json

from hermes_cli import update_completion


def test_the_dependency_warnings_are_the_last_thing_the_update_prints(tmp_path, monkeypatch, capsys):
    """The real completion, with its steps stubbed: the sync's warning comes after "Update complete!"."""
    from hermes_cli import update_receipt

    warning = "Disabled plugin 'guard' in /home/x: versions conflict; it is OFF until a later update"
    request = {"receipt": {"update_id": "u1"}, "gateway_mode": False, "windows_resume": None,
               "pm_receipt": {"update_id": "u1", "warnings": [{"message": warning, "at": "now"}]}}
    monkeypatch.setattr(update_completion, "_resume_receipt", lambda receipt: None)
    monkeypatch.setattr(update_completion, "_complete_selected", lambda request: print("✓ Update complete!") or True)
    monkeypatch.setattr(update_completion, "_read_terminal_receipt", lambda request: {"outcome": "success"})
    monkeypatch.setattr(update_receipt, "record_stage", lambda *args: None)
    monkeypatch.setattr(update_receipt, "finalize_pending_update_receipt", lambda *args: None)
    monkeypatch.setattr("hermes_cli.update_cmd._resume_windows_gateways_after_update", lambda token: None)

    assert update_completion._finish(request, tmp_path / "result.json") == 0

    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[0] == "✓ Update complete!" and lines[-1].endswith(warning)
    assert json.loads((tmp_path / "result.json").read_text(encoding="utf-8"))["exit_code"] == 0


def test_an_update_without_warnings_adds_nothing(capsys):
    update_completion._repeat_dependency_warnings({"pm_receipt": {"warnings": []}})
    update_completion._repeat_dependency_warnings({"pm_receipt": None})
    assert capsys.readouterr().out == ""


def test_an_update_without_its_packages_says_so_whole_in_the_last_line(tmp_path, monkeypatch, capsys):
    """The exit stays 0 (any other code makes the chat and the Desktop say the previous version still
    runs), so the last line has to carry it, however long the reason is."""
    from hermes_cli import update_receipt

    reason = "venv: the update stopped at plugin 'guard', which must be kept. " + "detail " * 200 + "THE END"
    monkeypatch.setattr("hermes_cli.venv_sync.arm_completion", lambda root: None)
    monkeypatch.setattr(update_completion, "_resume_receipt", lambda receipt: None)
    monkeypatch.setattr(update_completion, "_running_record", lambda request: None)
    monkeypatch.setattr(update_completion, "_record_owed_user_action", lambda request: True)
    receipts = iter([None, {"outcome": "success"}])
    monkeypatch.setattr(update_completion, "_read_terminal_receipt", lambda request: next(receipts))
    monkeypatch.setattr(update_receipt, "record_stage", lambda *args: None)
    monkeypatch.setattr(update_receipt, "finalize_pending_update_receipt", lambda *args: None)
    request = {"source": str(tmp_path), "home": str(tmp_path), "receipt": {"update_id": "u1"},
               "gateway_mode": False, "windows_resume": None, "desktop": False}

    code = update_completion._settle_after_commit(request, tmp_path / "result.json", "dependencies", reason)

    assert code == 0
    last = capsys.readouterr().out.strip().splitlines()[-1]
    assert last.startswith("✗ UPDATE NOT FINISHED") and "must be kept" in last and last.endswith("THE END")
