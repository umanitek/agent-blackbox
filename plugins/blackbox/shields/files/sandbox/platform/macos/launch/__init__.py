"""The macOS launcher's start-time add-ons: shell the launcher runs, after the profile text is made
and before the sandbox starts, that adjusts that one start (Facade over the modules below).

- :mod:`.env_sockets`: refuses the session sockets the environment names ($TMUX, $NVIM ...).
- :mod:`.smart_ports`: refuses the local services listening when the agent starts, keeping its own; under the internet limit,
  opens the usual dev-server ports no other program holds.
- :mod:`.grants`: says once per agent which of the terminal's privacy grants it inherits (a warning).
- :mod:`.strict_home`: opens the folder the agent starts in under strict home.
- :mod:`.keychains`: the keychains the person has, read again at each start (BB-079).
- :mod:`.own_sandbox`: starts Codex without its own sandbox, once the person said yes (BB-216).
- :mod:`.private_server`: gives OpenCode a server of its own inside the sandbox (BB-362).
- :mod:`.disclaim`: starts the agent on its own responsibility, so it never uses the terminal's privacy permissions.

:mod:`.unlimited` is read afterwards, by its own name (it reads the launcher, which reads this package): which running
agents started without their internet limit.

Usage::

    from .launch import env_sockets_script, exec_function, grants_script, smart_ports_script, smart_lines, disclaim_lines, strict_home_script, LISTENING
"""

from __future__ import annotations

from .disclaim import disclaim_lines, exec_function
from .env_sockets import env_sockets_script
from .grants import grants_script
from .keychains import keychains_script
from .own_sandbox import own_sandbox_script
from .private_server import PRIVATE_SERVER, server_lines
from .smart_ports import LISTENING, dev_port_lines, smart_lines, smart_ports_script
from .strict_home import strict_home_script

__all__ = ["LISTENING", "PRIVATE_SERVER", "dev_port_lines", "disclaim_lines", "env_sockets_script", "exec_function", "grants_script",
           "keychains_script", "own_sandbox_script", "server_lines", "smart_lines", "smart_ports_script", "strict_home_script"]
