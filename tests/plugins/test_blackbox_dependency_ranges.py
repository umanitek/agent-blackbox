"""An install by version range is judged by every listed version the range could install (FIX-0568).

``npm install easy-day-js@~1.11.21`` installs 1.11.21 or a later 1.11 release; the graph lists
the malicious 1.11.21. The lookup asked only for ``@~1.11.21`` and ``@*``, so the install passed in
Block while ``@1.11.21`` was refused.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection import detect_dependency
from plugins.blackbox.kernel.threat_ids import versions

LISTED = {"npm:easy-day-js@1.11.21": {"identifier": "dep:npm:easy-day-js@1.11.21", "severity": "critical",
                                       "kind": "malware", "source": "public"}}


class _Compiled:
    dependency = LISTED


@pytest.mark.parametrize("spec, version, admitted", [
    ("~1.11.21", "1.11.21", True), ("~1.11.21", "1.12.0", False), ("~1.11.21", "1.11.20", False),
    ("^1.11.0", "1.11.21", True), ("^1.11.0", "2.0.0", False), ("^0.2.3", "0.3.0", False), ("^0.0.3", "0.0.4", False),
    (">=1.11 <2", "1.11.21", True), (">=1.11 <2", "2.0.0", False), ("1.11.x", "1.11.21", True), ("1.x", "2.0.0", False),
    ("1.0.0 - 1.11", "1.11.21", True), ("1.0.0 - 1.11", "1.12.0", False),
    ("<1.11.21 || >=2", "1.11.21", False), ("<1.11.21 || >=2", "2.1.0", True),
    ("latest", "1.11.21", False), ("1.11.21", "1.11.21", False),        # a dist-tag and an exact version are not ranges
])
def test_a_range_admits_the_versions_npm_would_install(spec, version, admitted):
    assert versions.admits("npm", spec, version) is admitted


@pytest.mark.parametrize("command", ["npm install easy-day-js@~1.11.21", "npm i easy-day-js@^1.11.0",
                                     "yarn add easy-day-js@'>=1.11 <2'", "pnpm add easy-day-js@1.11.x"])
def test_an_install_by_a_range_that_admits_a_listed_version_is_found(command):
    found = detect_dependency("terminal", {"command": command}, _Compiled())
    assert [finding.identifier for finding in found] == ["dep:npm:easy-day-js@1.11.21"]


@pytest.mark.parametrize("command", ["npm install easy-day-js@^1.12.0", "npm install easy-day-js@~1.11.22",
                                     "npm install easy-day-js@latest"])
def test_an_install_by_a_range_that_admits_no_listed_version_is_left_alone(command):
    assert detect_dependency("terminal", {"command": command}, _Compiled()) == []
