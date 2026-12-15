from pathlib import Path

import remote_connections

PACKAGE = Path(remote_connections.__file__).resolve().parent
LIBS = PACKAGE / "libs"


def _sources(root: Path) -> list[Path]:
    return sorted(root.rglob("*.py"))


def _imports(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip().startswith(("import ", "from "))
    ]


def test_libs_never_import_entry_or_plugin_modules():
    for path in _sources(LIBS):
        for line in _imports(path):
            assert "remote_connections.authentication" not in line, (path, line)
            assert "remote_connections.__main__" not in line, (path, line)
            assert "remote_connections.plugins" not in line, (path, line)


def test_core_depends_on_nothing_above_it():
    for path in _sources(LIBS / "core"):
        for line in _imports(path):
            for layer in ("auth", "vault", "gui", "protocols", "plugin", "mcp_server"):
                assert f"remote_connections.libs.{layer}" not in line, (path, line)


def test_expected_subpackages_exist():
    for name in ("core", "vault", "auth", "gui", "protocols", "plugin"):
        assert (LIBS / name / "__init__.py").is_file(), name
