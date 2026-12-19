"""Recovery refuses corrupted metadata and never overwrites unrelated config."""
import json

from pm.environments import install_state_dir
from hermes_cli.runtime_state import recover_publication, runtime_lock


def test_invalid_journal_cannot_write_outside_home(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    repo = tmp_path / "repo"
    outside = tmp_path / "outside" / "config.yaml"
    outside.parent.mkdir()
    outside.write_text("untouched")
    state = install_state_dir(repo)
    state.mkdir(parents=True)
    journal = state / "publication.json"
    journal.write_text(json.dumps({"config": str(outside), "previous": "eA==", "facts_before": None}))
    damaged = journal.read_bytes()
    with runtime_lock(repo):
        recover_publication(repo)  # raising here would fail every later sync until someone repaired it
    assert outside.read_text() == "untouched"
    assert "outside Hermes state" in capsys.readouterr().err
    assert not journal.exists()
    assert [path.read_bytes() for path in state.glob("publication.json.damaged-*")] == [damaged]
