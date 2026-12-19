"""Recovery does not overwrite a config edited after interrupted publication, and does not block on it."""


def test_recovery_keeps_a_newer_config_and_sets_the_journal_aside(tmp_path, monkeypatch, capsys):
    from hermes_cli.runtime_state import recover_publication, runtime_lock
    from pm.publication import PluginSelection
    from pm import paths
    from pm.environments import install_state_dir

    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(paths, "repo_root", lambda: repo)
    config = tmp_path / "config.yaml"
    config.write_bytes(b"plugins:\n  enabled: [old]\n")
    with runtime_lock(repo):
        PluginSelection({"home": str(config.parent), "enabled": ["new"], "disabled": []}).publish(repo)
        config.write_bytes(config.read_bytes() + b"model: user-choice\n")
        changed = config.read_bytes()
        recover_publication(repo)  # raising here failed every later sync until someone repaired it
    assert config.read_bytes() == changed
    state = install_state_dir(repo)
    assert not (state / "publication.json").exists() and len(list(state.glob("publication.json.damaged-*"))) == 1
    assert "was changed after that" in capsys.readouterr().err
