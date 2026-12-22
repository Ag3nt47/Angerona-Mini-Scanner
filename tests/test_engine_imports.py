"""The packaged app must carry every module the Zero Breach source imports."""
from pathlib import Path
import types
import unittest
from unittest.mock import patch

from mini_scanner import engine_imports
from scripts import build

ENGINE = Path(engine_imports.__file__).resolve().parent / "assets/zero_breach/engine.py"


class EngineImports(unittest.TestCase):
    def test_a_submodule_named_by_a_from_import_is_packaged(self):
        modules = engine_imports.needed(
            "import json\nfrom ctypes import wintypes\nfrom collections import OrderedDict\n"
            "import tkinter\nfrom . import sibling\nimport third_party_package\n")
        # Packaging `ctypes` alone left `ctypes.wintypes` out of the Windows app, and the
        # engine then stopped on its first line there: every Zero Breach scan ended in an error.
        self.assertEqual(modules, ["collections", "ctypes", "ctypes.wintypes", "json"])

    def test_the_build_packages_what_the_bundled_engine_imports(self):
        modules = build.engine_imports()
        self.assertIn("ctypes.wintypes", modules)
        self.assertIn("sqlite3", modules)
        self.assertFalse([name for name in modules if name.partition(".")[0] in engine_imports.SKIPPED])

    def test_a_package_without_a_needed_module_is_reported(self):
        real = engine_imports.importlib.import_module

        def packaged(name):
            if name in {"ctypes.wintypes", "sqlite3"}:
                raise ModuleNotFoundError(f"No module named {name!r}", name=name)
            return types.SimpleNamespace() if name == "ctypes" else real(name)

        source = "import sqlite3\nimport json\nfrom ctypes import wintypes\nfrom os import sep\n"
        with patch.object(engine_imports.importlib, "import_module", side_effect=packaged):
            self.assertEqual(engine_imports.missing(source), ["ctypes.wintypes", "sqlite3"])
        self.assertEqual(engine_imports.missing(source), [])

    def test_this_python_has_everything_the_bundled_engine_imports(self):
        self.assertEqual(engine_imports.missing(ENGINE.read_text(encoding="utf-8")), [])


if __name__ == "__main__":
    unittest.main()
