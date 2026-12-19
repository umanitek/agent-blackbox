"""The person's tool start files (DOM-006 N7.20, N7.19): Vim, Neovim and Emacs run theirs as code each
time the person opens the editor (``:!cmd`` and ``system()`` in a vimrc, Lua in Neovim's ``init.lua``,
Lisp in ``~/.emacs``); irb and pry run ``~/.irbrc`` / ``~/.pryrc`` as Ruby, gdb runs ``~/.gdbinit``'s
``shell`` and ``python`` commands, psql runs ``~/.psqlrc``'s ``\\!`` commands, and readline's
``~/.inputrc`` binds keys to text typed into every bash or python prompt; tmux and screen run their
config's ``run-shell`` / ``exec`` lines, sqlite3 its ``.shell``, IPython its startup scripts, R its
``.Rprofile``, lldb and ghci theirs. Each runs outside any agent
sandbox, so a line an agent appends there runs later with the person's rights — the same shape as a
shell startup file, and decided by the same ``shell-startup`` permission (:func:`..is_shell_startup`).

Every layer reads these lists: the hooks judge a write to any of them, the agent sandbox keeps the
existing ones read-only whatever the person picks, and the root helper's watch reports a change.

What an agent loses inside the sandbox (stated, review of fae7715dc5): an editor it runs there can not
write into these folders — Vim's netrw history and an undo or swap folder set under ``~/.vim``,
lazy.nvim's ``lazy-lock.json``, Emacs's packages and caches under ``~/.emacs.d`` — so it warns,
installing editor plugins from inside is refused, and IPython keeps its history in memory there (its
history database lives in the profile folder). Neovim's own swap, undo and shada live in
``~/.local/state`` and are untouched.

What is NOT done, deliberately: a missing tool file or folder gets no placeholder. Their mere
existence changes what the tool does — an empty ``~/.vimrc`` stops Vim loading its defaults, an
empty ``~/.emacs.d`` makes Emacs ignore ``~/.config/emacs``, an empty ``~/.vim`` stops Vim 9.1 using
``~/.config/vim``, an empty ``~/.inputrc`` hides ``/etc/inputrc``'s key bindings — so inside the
sandbox a missing one can be created; the hooks still refuse that write in every mode.

Usage::

    tool_start.files("/home/me")          # ["/home/me/.vimrc", …]
    tool_start.FOLDER_TEMPLATES            # ("{home}/.vim", …): startup folders
    tool_start.is_start("/home/me/.config/nvim/lua/x.lua")   # True
"""

from __future__ import annotations

import os

#: Start files, relative to the home: the editors', then irb, pry, gdb, psql and readline's (N7.19),
#: their XDG places (gdb 11+, irb, pry), and tmux, screen, sqlite3, R, lldb and ghci's (review).
FILES = (".vimrc", ".gvimrc", ".exrc", ".emacs", ".emacs.el", ".irbrc", ".pryrc", ".gdbinit", ".psqlrc", ".inputrc",
         ".config/gdb/gdbinit", ".config/gdb/gdbearlyinit", ".config/irb/irbrc", ".config/pry/pryrc",
         ".tmux.conf", ".config/tmux/tmux.conf", ".screenrc", ".sqliterc", ".Rprofile", ".lldbinit", ".ghci",
         ".config/ghc/ghci.conf")
#: Folders, relative to the home, whose files the editor runs (init files, plugins, ftplugins, autoload),
#: and Neovim's data folder, where its plugin managers keep the plugins it loads (``site/pack``,
#: lazy.nvim's ``lazy``; review of fae7715dc5).
FOLDERS = (".vim", ".config/vim", ".config/nvim", ".local/share/nvim", ".emacs.d", ".config/emacs",
           # IPython: every profile's startup/ scripts and its ipython_config.py run at start (review).
           ".ipython")
#: :data:`FOLDERS` as the place lists spell them.
FOLDER_TEMPLATES = tuple("{home}/" + folder for folder in FOLDERS)


def files(home: str) -> list[str]:
    """The start files in *home*."""
    return [os.path.join(home.rstrip("/"), name) for name in FILES]


def is_start(path: str) -> bool:
    """True for an editor start file, or a place in or at one of the editor folders, in any home."""
    path = path.rstrip("/")
    if any(path.endswith("/" + name) for name in FILES):
        return True
    return any(path.endswith("/" + folder) or ("/" + folder + "/") in path + "/" for folder in FOLDERS)


__all__ = ["FILES", "FOLDERS", "FOLDER_TEMPLATES", "files", "is_start"]
