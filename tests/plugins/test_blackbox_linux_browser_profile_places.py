"""Every browser's profile places are closed to WRITES inside the Linux agent sandbox, from the ONE
kernel list (``kernel.protected_defaults.BROWSER_PROFILE_PLACES``, LES-137; the engine lead's
automation-browsers fix, the manager's order).

The dashboard's pairing trusts a browser run on its own profile. An agent that writes a profile
(a folder made inside a root, ``Local State``, ``Preferences``, an ``Extensions`` entry) or Firefox's
``profiles.ini`` could prepare one the person's browser then runs with the agent's extension. The hooks
refuse such a write; the sandbox now does too. Reads stay open (the credential stores inside are
hidden by the credential-stores rule: the strongest action wins).
"""

from __future__ import annotations

from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import profile


def _lines(home: str) -> list[str]:
    places = build([], [], [], f"{home}/canary", is_folder=lambda _path: True)
    return profile.render(places, home=home, runtime="/run/user/1000").splitlines()


def test_every_linux_profile_place_in_the_kernel_list_is_closed_to_writes(tmp_path):
    home = str(tmp_path / "home")
    lines = _lines(home)
    linux = [place for place in protected_defaults.BROWSER_PROFILE_PLACES if not place.startswith("~/Library/")]
    assert linux, "precondition: the kernel list names Linux places"
    missing = [place for place in linux
               if f"ro {place.replace('~', home, 1)}" not in lines and f"ro-file {place.replace('~', home, 1)}" not in lines]
    assert missing == [], f"browser profile places writable inside the Linux sandbox: {missing[:5]}"


def test_firefoxs_profile_list_is_a_read_only_file_and_a_chrome_root_a_read_only_folder(tmp_path):
    home = str(tmp_path / "home")
    lines = _lines(home)
    assert f"ro-file {home}/.mozilla/firefox/profiles.ini" in lines
    assert f"ro {home}/.config/google-chrome" in lines


def test_the_macos_places_are_not_rendered_on_linux(tmp_path):
    assert not any("/Library/" in line for line in _lines(str(tmp_path / "home")) if line.startswith(("ro ", "ro-file ")))
