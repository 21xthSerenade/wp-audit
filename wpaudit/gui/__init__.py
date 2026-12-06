"""wp-audit web GUI package (v1.2, P0).

Stdlib-only local server + JSON API over the existing engine.
See wpaudit/gui/server.py for the full description.
"""

from .server import GuiApp, cmd_gui, make_server, serve

__all__ = ["GuiApp", "cmd_gui", "make_server", "serve"]
