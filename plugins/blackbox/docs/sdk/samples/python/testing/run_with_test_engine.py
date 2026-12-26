import os
import subprocess
import sys

from blackbox.models import Finding, Verdict
from blackbox.testing import FakeEngine

page_sample = sys.argv[1]
finding = Finding(id="f-1", category="fileaccess", severity="critical", title="Access to a user-protected path")
with FakeEngine() as engine:
    engine.script_check(Verdict(decision="flag", findings=(finding,)))
    environment = {**os.environ, "BLACKBOX_HOME": str(engine.home)}
    subprocess.run([sys.executable, page_sample], env=environment, check=True, timeout=60)
