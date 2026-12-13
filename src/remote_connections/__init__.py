"""AI Remote Connections: stdio MCP server with an independent credential vault."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

__version__ = "0.1.0"

PRODUCT_NAME = "AI Remote Connections"
GUI_NAME = "Authentication"
MCP_SERVER_ID = "remote-connections"
MCP_EXE_NAME = "remote-connections.exe"
GUI_EXE_NAME = "authentication.exe"


def load_remote_connections() -> ModuleType:
    """Load remote-connections.py (hyphenated filename is not an importable module)."""
    name = "remote_connections.remote_connections"
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    path = Path(__file__).with_name("remote-connections.py")
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
