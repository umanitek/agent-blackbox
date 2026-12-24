import os
import subprocess
import sys

from blackbox.models import Verdict
from blackbox.testing import FakeEngine

page_sample = sys.argv[1]
with FakeEngine() as engine:
    engine.script_check(Verdict(decision="block", message="Blocked: this downloads a script and runs it straight away."))
    environment = {**os.environ, "BLACKBOX_HOME": str(engine.home)}
    subprocess.run([sys.executable, page_sample], env=environment, check=True, timeout=60)
