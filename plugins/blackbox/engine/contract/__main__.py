"""``python -m plugins.blackbox.engine.contract``: regenerate the committed spec and client models."""

from .. import contract

for path in contract.write_generated():
    print(f"wrote {path}")
