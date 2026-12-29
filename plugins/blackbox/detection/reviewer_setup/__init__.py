"""``blackbox setup-llm`` — configure the opt-in LLM second-opinion reviewer.

Finds an API key the operator already gave Hermes (read through Hermes, never
from a file — see :mod:`.discovery`) and asks before using it; keys are masked on screen.

KI-371: a key that lives in an environment variable Hermes loads (``~/.hermes/.env``)
is saved as that variable's NAME (``llm.api_key_env``), never copied into config.yaml;
only a key typed or pasted here is stored, in Blackbox's own closed key file. Nothing is switched on without
the operator's yes: an unattended run (no terminal) only says how to turn it on.
"""

from __future__ import annotations

import argparse
from typing import Any, Optional

from ...kernel import settings
from ...kernel.host_secrets import read_host_secret, reviewer_key
from .. import reviewer as llm
from ...kernel.config import BlackboxConfig, load_blackbox_config
from .discovery import (_LLM_KEY_ENV_VARS, _env_key, _hermes_llm_candidate, copied_key_env, reachable_key_env,
                        stored_llm_entry)

# ---------------------------------------------------------------------------
# setup-llm: interactive picker for the optional LLM reviewer
# ---------------------------------------------------------------------------

def _tty():
    """Return an interactive /dev/tty handle, or None (piped / no terminal)."""
    try:
        return open("/dev/tty", "r+", encoding="utf-8")
    except Exception:
        return None


def _ask(prompt: str, tty) -> str:
    """Print *prompt* and read one trimmed line from the tty (or stdin)."""
    if tty is not None:
        tty.write(prompt)
        tty.flush()
        line = tty.readline()
        return line.strip() if line else ""
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def _mask_key(key: str) -> str:
    """Show a key as ``sk-a…wxyz`` — enough to recognize, not enough to leak."""
    key = key or ""
    if len(key) <= 8:
        return "****"
    return f"{key[:4]}…{key[-4:]}"


def _auto_llm_candidate() -> tuple[str, Optional[dict[str, str]]]:
    cfg = load_blackbox_config()
    if cfg.llm_ready:
        return "Blackbox", {
            "source": "Blackbox",
            "provider": cfg.llm_provider,
            "model": cfg.llm_model,
            "api_key": cfg.llm_api_key,
            "api_key_env": "",
        }
    candidate = _hermes_llm_candidate()
    return (candidate["source"], candidate) if candidate else ("", None)


def _resolve_key(source: str, provider: str) -> tuple[str, str]:
    """(key, variable name to save instead of it — "" to save the key itself) from *source*.

    ``new`` reads ``BLACKBOX_LLM_API_KEY`` (how the installer hands over a key: an
    environment variable, never a command-line argument other programs can list).
    """
    if source == "new":
        return read_host_secret("BLACKBOX_LLM_API_KEY"), ""
    candidate = _hermes_llm_candidate() if source == "hermes" else None
    if candidate and candidate["provider"] == provider:
        return candidate["api_key"], reachable_key_env(candidate)
    return _env_key(provider)


def _llm_payload(provider: str, model: str, api_key: str, api_key_env: str) -> dict[str, Any]:
    """The settings to save: the variable's name when there is one (no copy), else the key."""
    key = {"api_key_env": api_key_env} if api_key_env else {"api_key": api_key}
    return {"llm": {"enabled": True, "provider": provider, "model": model, **key}}


def _operator_agrees(candidate: dict[str, str]) -> bool:
    """Ask on the terminal before the reviewer starts sending text to the provider; no terminal = no."""
    where = f"{candidate['provider']} key from {candidate['source']} ({_mask_key(candidate['api_key'])})"
    tty = _tty()
    if tty is None:
        print(f"Found a {where}. The LLM reviewer would send the text your agent reads to "
              f"{candidate['provider']}; it stays off until you turn it on:  blackbox setup-llm")
        return False
    try:
        answer = _ask(f"Use the {where} for the LLM reviewer? It sends the text your agent reads "
                      f"to {candidate['provider']} for a second opinion. [y/N]: ", tty)
    finally:
        tty.close()
    return answer.strip().lower() in ("y", "yes")


def _replace_copied_key(candidate: dict[str, str]) -> None:
    """KI-371 clean-up: a key an earlier setup copied becomes its variable's name."""
    if read_host_secret("BLACKBOX_LLM_API_KEY") or not (stored_llm_entry().get("api_key") or reviewer_key.read()):
        return
    name = copied_key_env(candidate["provider"], candidate["api_key"])
    if name and settings.write_settings({"llm": {"api_key_env": name}}).get("ok"):
        print(f"The reviewer's key is now read from {name}; Blackbox's own copy was removed.")


def _warn_when_unreadable(provider: str, model: str, api_key: str) -> None:
    """Ask the reviewer one built-in question and say so when its answer can not be read: "enabled" alone would leave a
    reviewer that never flags unnoticed (BB-304). It stays on: a provider that is away for now looks the same."""
    why = llm.unreadable(BlackboxConfig(llm_enabled=True, llm_provider=provider, llm_model=model, llm_api_key=api_key))
    if why:
        default = llm.default_model(provider)
        print(f"WARNING: a test question to {model} got no usable answer: {why}. Until it does, the reviewer flags nothing.")
        if model != default:
            print(f"A model Blackbox can read:  blackbox setup-llm --provider {provider} --model {default}")


def _say_enabled(provider: str, model: str, api_key: str) -> None:
    """What the person is told once the reviewer they set up is saved, with the warning when it can not be read."""
    print(f"\nLLM reviewer enabled: provider={provider}  model={model}  key={_mask_key(api_key)}\n"
          "It gives a second opinion on prompt injection over the observer path (never blocks).\n"
          "Disable anytime with:  hermes blackbox setup-llm --disable")
    _warn_when_unreadable(provider, model, api_key)


def _reuse_found_config(ask_it: bool = True) -> Optional[int]:
    """Use a reviewer config found elsewhere (Blackbox's own, or Hermes's). *ask_it* False: one already in use is not
    asked a test question (an installer's run).

    Returns the command's exit code when one was found, or None when there is none.
    """
    source, candidate = _auto_llm_candidate()
    if not candidate:
        return None
    if source == "Blackbox":
        _replace_copied_key(candidate)
        print(
            f"LLM reviewer already configured: "
            f"provider={candidate['provider']}  model={candidate['model']}"
        )
        if ask_it:
            _warn_when_unreadable(candidate["provider"], candidate["model"], candidate["api_key"])
        return 0
    if not _operator_agrees(candidate):
        return 2
    result = settings.write_settings(_llm_payload(
        candidate["provider"], candidate["model"], candidate["api_key"], reachable_key_env(candidate)))
    if not result.get("ok"):
        print(f"error: could not save settings: {result.get('errors')}")
        return 1
    print(
        f"LLM reviewer enabled from {source}: "
        f"provider={candidate['provider']}  model={candidate['model']}"
    )
    _warn_when_unreadable(candidate["provider"], candidate["model"], candidate["api_key"])
    return 0


def cmd_setup_llm(args: argparse.Namespace) -> int:
    """Configure the opt-in LLM prompt-injection reviewer.

    Interactive by default (reads /dev/tty); fully scriptable via flags. Writes
    ``plugins.entries.blackbox.llm.*`` through the shared settings writer.
    """
    if args.disable:
        result = settings.write_settings({"llm": {"enabled": False}})
        print("LLM reviewer disabled." if result.get("ok") else f"error: {result.get('errors')}")
        return 0 if result.get("ok") else 1

    explicit = any(
        getattr(args, name, None)
        for name in ("provider", "model", "key_source", "api_key")
    )
    if not explicit and not getattr(args, "configure", False):
        reused = _reuse_found_config(ask_it=not args.auto)
        if reused is not None:
            return reused
        if args.auto:
            print("No reusable Hermes LLM config found.")
            return 2

    tty = _tty()
    try:
        # --- provider -------------------------------------------------------
        provider = args.provider
        if not provider:
            if tty is None and not args.api_key:
                print("error: setup-llm needs a terminal, or pass --provider/--model/--api-key.")
                return 2
            ans = _ask("AI provider for the reviewer — [1] OpenAI (default)  [2] Anthropic: ", tty)
            provider = "anthropic" if ans in ("2", "anthropic") else "openai"

        # --- key source + resolution ---------------------------------------
        source = args.key_source
        api_key, api_key_env = args.api_key or "", ""
        if not api_key:
            if not source:
                ans = _ask("API key — [1] from Hermes env (default)  [2] paste a new key: ", tty)
                source = "new" if ans == "2" else "hermes"
            api_key, api_key_env = _resolve_key(source, provider)
            if not api_key:
                env_hint = " / ".join(_LLM_KEY_ENV_VARS.get(provider, ()))
                if source != "new":
                    print(f"  No {provider} key found in the environment ({env_hint}).")
                api_key = _ask_secret("  Paste the API key: ", tty)

        if not api_key:
            print("error: no API key provided — nothing saved.")
            return 2

        # --- model ----------------------------------------------------------
        model = (args.model or "").strip()
        if not model:
            default_model = llm.default_model(provider)
            ans = _ask(f"Model id [{default_model}]: ", tty) if tty is not None else ""
            model = ans or default_model

        # --- persist --------------------------------------------------------
        result = settings.write_settings(_llm_payload(provider, model, api_key, api_key_env))
        if not result.get("ok"):
            print(f"error: could not save settings: {result.get('errors')}")
            return 1
        _say_enabled(provider, model, api_key)
        return 0
    finally:
        if tty is not None:
            try:
                tty.close()
            except Exception:
                pass


def _ask_secret(prompt: str, tty) -> str:
    """Read a secret without echoing when possible; fall back to a plain read."""
    try:
        import getpass

        return getpass.getpass(prompt).strip()
    except Exception:
        return _ask(prompt, tty)
