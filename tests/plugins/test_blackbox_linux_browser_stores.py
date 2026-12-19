"""Every browser's saved sign-ins and cookies are hidden inside the Linux agent sandbox, from the ONE
kernel list (DOM-006 N8; ``kernel.protected_defaults.BROWSER_CREDENTIAL_STORES``, LES-137).

The hooks already refuse a read of them; the list's own doc says the sandboxes did not close them yet
and are to read the same list. A session cookie is the account, and Firefox's ``cookies.sqlite`` is
plain text: an agent in the sandbox read every site's session with ``sqlite3``, ``cp`` or ``strings``.
The launcher's ``*`` matches ONE path part (the hooks' matcher spans folders), so Chromium's
``<profile>/Network/Cookies`` (Chrome 96+) needs a pattern one level deeper; both are rendered.
"""

from __future__ import annotations

import fnmatch

from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import profile

RUNTIME = "/run/user/1000"


def _hidden_globs(home: str) -> list[str]:
    places = build([], [], [], f"{home}/canary", is_folder=lambda _path: True)
    lines = profile.render(places, home=home, runtime=RUNTIME).splitlines()
    return [line.split(" ", 1)[1] for line in lines if line.startswith(("hide-glob ", "hide-file "))]


def _launcher_matches(pattern: str, path: str) -> bool:
    """The launcher's glob: one part per ``*``."""
    parts, names = pattern.split("/"), path.split("/")
    return len(parts) == len(names) and all(fnmatch.fnmatchcase(name, part) for part, name in zip(parts, names))


def test_every_linux_store_in_the_kernel_list_is_hidden(tmp_path):
    home = str(tmp_path / "home")
    hidden = _hidden_globs(home)
    linux = [store for store in protected_defaults.BROWSER_CREDENTIAL_STORES if not store.startswith("~/Library/")]
    assert linux, "precondition: the kernel list names Linux stores"
    missing = [store for store in linux if store.replace("~", home, 1) not in hidden]
    assert missing == [], f"browser stores readable inside the Linux sandbox: {missing[:5]}"


def test_chromes_network_cookies_and_firefoxs_profile_stores_are_reached(tmp_path):
    home = str(tmp_path / "home")
    hidden = _hidden_globs(home)
    for path in (f"{home}/.config/google-chrome/Default/Network/Cookies", f"{home}/.config/google-chrome/Profile 1/Login Data",
                 f"{home}/.mozilla/firefox/abcd.default-release/cookies.sqlite", f"{home}/.mozilla/firefox/abcd.default-release/key4.db"):
        assert any(_launcher_matches(glob, path) for glob in hidden), f"{path} is readable inside the Linux sandbox"


def test_operas_flatpak_browsers_and_chrome_unstable_are_reached_too(tmp_path):
    """Review FIX FIRST on 39e3742483: Opera on Linux keeps its profile in ~/.config/opera itself (no
    profile folder), and Flatpak Edge, Vivaldi and Opera, google-chrome-unstable and ``Web
    Data-journal`` were not in the kernel list."""
    home = str(tmp_path / "home")
    hidden = _hidden_globs(home)
    for path in (f"{home}/.config/opera/Cookies", f"{home}/.config/opera/Network/Cookies", f"{home}/.config/opera/Login Data",
                 f"{home}/.var/app/com.opera.Opera/config/opera/Network/Cookies",
                 f"{home}/.var/app/com.microsoft.Edge/config/microsoft-edge/Default/Network/Cookies",
                 f"{home}/.var/app/com.vivaldi.Vivaldi/config/vivaldi/Default/Login Data",
                 f"{home}/.config/google-chrome-unstable/Default/Network/Cookies",
                 f"{home}/.config/google-chrome/Default/Web Data-journal"):
        assert any(_launcher_matches(glob, path) for glob in hidden), f"{path} is readable inside the Linux sandbox"


def test_the_macos_stores_are_not_rendered_on_linux(tmp_path):
    assert not any("/Library/" in glob for glob in _hidden_globs(str(tmp_path / "home")))
