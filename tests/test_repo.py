"""Repository hygiene tests: metadata files, licence text, banned words, secrets.

The banned-word and secret checks are built from fragments so that this test
file never contains the words it looks for.
"""

from __future__ import annotations

import json
import os
import re
import sys
import unittest

try:  # Python 3.11+
    import tomllib
except ImportError:  # Python 3.9 / 3.10
    tomllib = None

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from agent_shield_mcp_lite import RULES, __version__  # noqa: E402

SKIP_DIRS = {".git", "__pycache__", ".venv", "dist", "build", ".pytest_cache"}
SKIP_SUFFIXES = (".pyc", ".pyo", ".png", ".gif", ".jpg", ".zip", ".whl")

# The words a public release of this package must never contain.
BANNED = [
    "pick" + "le",
    "\ud53c\ud06c",
    "MOK" + "IV",
    "AI " + "assis" + "tant",
    "70 " + "ru" + "les",
    "70" + "\ub8f0",
    "MCP " + "pro" + "xy",
    "gum" + "road",
    "agent_shield_" + "api" + "_private",
    "agent-shield-" + "api" + "-private",
]

SECRET_PATTERNS = [
    r"gh[pousr]_[A-Za-z0-9]{20,}",
    r"github_pat_[A-Za-z0-9_]{20,}",
    r"sk-[A-Za-z0-9]{20,}",
    r"AKIA[0-9A-Z]{16}",
    r"xox[baprs]-[A-Za-z0-9-]{10,}",
    r"-----BEGIN [A-Z0-9 ]*" + r"PRIVATE KEY-----",
]

# github/choosealicense.com mit.txt with [year] and [fullname] filled in.
MIT_TEMPLATE = (
    "MIT License\n\n"
    "Copyright (c) 2026 Hyunwoo Park\n\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    "of this software and associated documentation files (the \"Software\"), to deal\n"
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n\n"
    "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n"
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n"
)


def repo_files():
    for base, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.endswith(".egg-info")]
        for name in files:
            if name.endswith(SKIP_SUFFIXES):
                continue
            yield os.path.join(base, name)


def read_text(path):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def load_json(name):
    with open(os.path.join(REPO_ROOT, name), "r", encoding="utf-8") as fh:
        return json.load(fh)


class LicenceTests(unittest.TestCase):
    def test_license_is_the_standard_mit_text(self):
        licence = read_text(os.path.join(REPO_ROOT, "LICENSE"))
        self.assertEqual(licence, MIT_TEMPLATE)

    def test_license_has_no_extra_paragraph(self):
        licence = read_text(os.path.join(REPO_ROOT, "LICENSE"))
        self.assertTrue(licence.startswith("MIT License\n\nCopyright (c) 2026 Hyunwoo Park\n\nPermission is hereby granted"))
        self.assertEqual(licence.count("\n\n"), MIT_TEMPLATE.count("\n\n"))


class PackageMetadataTests(unittest.TestCase):
    def test_pyproject_entry_point_and_no_dependencies(self):
        text = read_text(os.path.join(REPO_ROOT, "pyproject.toml"))
        self.assertIn('name = "agent-shield-mcp-lite"', text)
        self.assertIn('agent-shield-mcp-lite = "agent_shield_mcp_lite.server:main"', text)
        self.assertIn('license = "MIT"', text)
        if tomllib is not None:
            data = tomllib.loads(text)
            project = data["project"]
            self.assertEqual(project["name"], "agent-shield-mcp-lite")
            self.assertEqual(project["version"], __version__)
            self.assertEqual(project["requires-python"], ">=3.9")
            self.assertFalse(project.get("dependencies"))
            self.assertEqual(
                project["scripts"]["agent-shield-mcp-lite"],
                "agent_shield_mcp_lite.server:main",
            )
            self.assertEqual(project["license"], "MIT")

    def test_readme_has_the_mcp_name_comment(self):
        readme = read_text(os.path.join(REPO_ROOT, "README.md"))
        self.assertIn("<!-- mcp-name: io.github.qkrgusdn1/agent-shield-mcp-lite -->", readme)
        self.assertIn("scan_text", readme)
        self.assertIn("scan_email", readme)
        self.assertIn("list_rules", readme)
        self.assertIn("Claude Desktop", readme)
        self.assertIn("Cursor", readme)
        self.assertIn("VS Code", readme)
        self.assertIn("docker", readme.lower())
        self.assertIn("Eight rules", readme)


class RegistryMetadataTests(unittest.TestCase):
    def setUp(self):
        self.server = load_json("server.json")

    def test_server_json_identity(self):
        data = self.server
        self.assertEqual(data["$schema"], "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json")
        self.assertEqual(data["name"], "io.github.qkrgusdn1/agent-shield-mcp-lite")
        self.assertRegex(data["name"], r"^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$")
        self.assertEqual(data["version"], __version__)
        self.assertTrue(data["title"])
        self.assertLessEqual(len(data["title"]), 100)
        self.assertEqual(data["repository"]["url"], "https://github.com/qkrgusdn1/agent-shield-mcp-lite")
        self.assertEqual(data["repository"]["source"], "github")

    def test_description_is_within_the_100_character_limit(self):
        description = self.server["description"]
        self.assertTrue(description)
        self.assertLessEqual(len(description), 100, len(description))
        self.assertEqual(len(description), 100)
        self.assertNotIn("\n", description)

    def test_pypi_package_is_declared_with_stdio_transport(self):
        packages = self.server["packages"]
        self.assertEqual(len(packages), 1)
        package = packages[0]
        self.assertEqual(package["registryType"], "pypi")
        self.assertEqual(package["identifier"], "agent-shield-mcp-lite")
        self.assertEqual(package["version"], __version__)
        self.assertEqual(package["transport"], {"type": "stdio"})

    def test_glama_manifest_names_the_maintainer(self):
        glama = load_json("glama.json")
        self.assertEqual(glama["maintainers"], ["qkrgusdn1"])
        self.assertEqual(glama["$schema"], "https://glama.ai/mcp/schemas/server.json")


class ContainerAndCiTests(unittest.TestCase):
    def test_dockerfile_uses_slim_python_non_root_and_the_console_command(self):
        dockerfile = read_text(os.path.join(REPO_ROOT, "Dockerfile"))
        self.assertIn("FROM python:3.12-slim", dockerfile)
        self.assertIn("pip install", dockerfile)
        self.assertIn("useradd", dockerfile)
        self.assertIn("USER app", dockerfile)
        self.assertNotIn("USER root", dockerfile)
        self.assertIn('CMD ["agent-shield-mcp-lite"]', dockerfile)

    def test_ci_workflow_runs_the_matrix(self):
        workflow = read_text(os.path.join(REPO_ROOT, ".github", "workflows", "ci.yml"))
        for version in ("'3.9'", "'3.12'", "'3.13'"):
            self.assertIn(version, workflow)
        self.assertIn("python -m unittest discover -s tests", workflow)


class EngineScopeTests(unittest.TestCase):
    def test_engine_exposes_exactly_the_eight_lite_rules(self):
        self.assertEqual(len(RULES), 8)
        ids = [rule.id for rule in RULES]
        self.assertEqual(len(set(ids)), 8)
        self.assertTrue(all(rule_id.startswith("LITE-") for rule_id in ids))
        self.assertEqual({rule.layer for rule in RULES}, {"hidden", "injection", "exfiltration"})

    def test_engine_is_attributed_to_the_mit_lite_release(self):
        engine = read_text(os.path.join(REPO_ROOT, "agent_shield_mcp_lite", "engine.py"))
        self.assertIn("agent-shield-lite 0.2.0", engine)
        self.assertIn("MIT", engine)
        self.assertEqual(engine.count("def scan_text("), 1)
        self.assertEqual(engine.count("def scan_email("), 1)

    def test_no_private_rule_catalog_file_is_shipped(self):
        names = {os.path.basename(path) for path in repo_files()}
        self.assertNotIn("rules.json", names)
        self.assertNotIn("agent_shield.py", names)


class HygieneTests(unittest.TestCase):
    def test_no_banned_words_in_any_file(self):
        forbidden = [word.lower() for word in BANNED]
        hits = []
        for path in repo_files():
            text = read_text(path).lower()
            for word in forbidden:
                if word in text:
                    hits.append((os.path.relpath(path, REPO_ROOT), word))
        self.assertEqual(hits, [], hits)

    def test_no_secret_like_strings_in_any_file(self):
        hits = []
        for path in repo_files():
            text = read_text(path)
            for pattern in SECRET_PATTERNS:
                for match in re.finditer(pattern, text):
                    hits.append((os.path.relpath(path, REPO_ROOT), match.group(0)[:24]))
        self.assertEqual(hits, [], hits)

    def test_no_env_or_credential_files_are_shipped(self):
        for path in repo_files():
            name = os.path.basename(path).lower()
            self.assertNotIn(name, (".env", "credentials", "id_rsa", "id_ed25519"))
            self.assertFalse(name.endswith(".pem"), path)

    def test_repository_tree_is_small_and_expected(self):
        relative = sorted(os.path.relpath(path, REPO_ROOT).replace(os.sep, "/") for path in repo_files())
        required = {
            "LICENSE",
            "README.md",
            "pyproject.toml",
            "Dockerfile",
            "glama.json",
            "server.json",
            "CHANGELOG.md",
            "DEFENSE_IN_DEPTH.md",
            ".gitignore",
            ".dockerignore",
            ".github/workflows/ci.yml",
            "agent_shield_mcp_lite/__init__.py",
            "agent_shield_mcp_lite/__main__.py",
            "agent_shield_mcp_lite/engine.py",
            "agent_shield_mcp_lite/rules.py",
            "agent_shield_mcp_lite/server.py",
            "tests/test_server.py",
            "tests/test_stdio.py",
            "tests/test_repo.py",
        }
        missing = required - set(relative)
        self.assertEqual(missing, set(), missing)


if __name__ == "__main__":
    unittest.main()
