"""The Python client's namespace methods take every parameter after the required identifiers by keyword only.

Contract (the whole-branch code-quality review of the engine SDK, its public-API finding on positional parameters):
no public method of a namespace (``bb.findings``, ``bb.agents``, ``bb.shields.network.ssh`` … every ``_Namespace``) takes an
optional or a boolean parameter by position, so adding or reordering one after release never changes what an
existing call means (``bb.agents.protect("x", False)``). The same holds for a held change's ``wait`` (its
``timeout`` and ``poll_every``), sync and async.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil
import sys
from pathlib import Path

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk" / "python"
if str(SDK) not in sys.path:
    sys.path.insert(0, str(SDK))

from blackbox import _namespaces, aio, events, namespaces, pages

_POSITIONAL = (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)


def _namespace_classes() -> list[type]:
    """Every namespace class of the Python client: each ``_Namespace`` subclass its modules define."""
    modules = [namespaces, events] + [importlib.import_module(info.name)   # sub-packages too (_namespaces.network)
                                      for info in pkgutil.walk_packages(_namespaces.__path__, "blackbox._namespaces.")]
    found = {cls for module in modules for _, cls in inspect.getmembers(module, inspect.isclass)
             if issubclass(cls, namespaces._Namespace) and cls is not namespaces._Namespace}
    return sorted(found, key=lambda cls: cls.__qualname__)


def test_no_namespace_method_takes_an_optional_or_boolean_parameter_by_position():
    classes = _namespace_classes()
    assert len(classes) >= 25, [cls.__name__ for cls in classes]
    wrong = []
    for cls in classes:
        for name, method in inspect.getmembers(cls, inspect.isfunction):
            if name.startswith("_"):
                continue
            for parameter in list(inspect.signature(method).parameters.values())[1:]:
                optional = parameter.default is not inspect.Parameter.empty
                boolean = "bool" in str(parameter.annotation)
                if parameter.kind in _POSITIONAL and (optional or boolean):
                    wrong.append(f"{cls.__name__}.{name}({parameter.name})")
    assert wrong == []


def test_a_held_changes_wait_takes_its_options_by_keyword_only():
    for wait in (pages.Change.wait, aio.AsyncChange.wait):
        positional = [parameter.name for parameter in list(inspect.signature(wait).parameters.values())[1:]
                      if parameter.kind in _POSITIONAL]
        assert positional == [], (wait.__qualname__, positional)
