"""Standard-library modules the Zero Breach source needs from the packaged app.

The engine is a source asset that the app runs in a child process, so the packager cannot
see its imports. The build lists them from here, and the packaged self-test checks them.
"""
from __future__ import annotations

import ast
import importlib
import importlib.util
import sys

# Imports the engine makes only on another platform, or only for its own optional window.
SKIPPED = {"tkinter", "__future__"} | (
    {"termios", "tty", "posixpath"} if sys.platform == "win32" else {"winreg", "msvcrt"})


def imported(source):
    """Each standard-library module the source imports, with the names it takes from it."""
    found = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.setdefault(alias.name, set())
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            found.setdefault(node.module, set()).update(alias.name for alias in node.names)
    return {module: names for module, names in found.items()
            if module.partition(".")[0] in sys.stdlib_module_names
            and module.partition(".")[0] not in SKIPPED}


def is_module(name):
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def needed(source):
    """Every module to package. `from ctypes import wintypes` names a submodule, and
    packaging `ctypes` alone leaves it out."""
    modules = set()
    for module, names in imported(source).items():
        modules.add(module)
        modules.update(f"{module}.{name}" for name in names if name != "*" and is_module(f"{module}.{name}"))
    return sorted(modules)


def missing(source):
    """Modules the source imports that this program does not contain."""
    absent = []
    for module, names in sorted(imported(source).items()):
        try:
            loaded = importlib.import_module(module)
        except ModuleNotFoundError:
            absent.append(module)
            continue
        except Exception:  # present, but not usable on this platform
            continue
        for name in sorted(names):
            if name == "*" or hasattr(loaded, name):
                continue
            try:
                importlib.import_module(f"{module}.{name}")
            except ModuleNotFoundError:
                absent.append(f"{module}.{name}")
            except Exception:
                pass
    return absent
