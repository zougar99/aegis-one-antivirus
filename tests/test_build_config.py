"""Guards for the packaging configuration.

A PyInstaller bug does not fail in tests — it fails on the user's machine, after
a 100 MB download. These checks catch the two failure modes that actually
happened during development:

1. `collect_submodules("aegis_one")` silently returning [] because `src/` was
   not on sys.path. The frozen app then crashes on the first page build.
2. A data path or hidden import pointing at a file that has moved.
"""

from __future__ import annotations

import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "src")):
    if p not in sys.path:
        sys.path.insert(0, p)

SPEC = os.path.join(ROOT, "aegis_one.spec")
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "build-release.yml")


class SpecTests(unittest.TestCase):
    def setUp(self):
        self.spec = open(SPEC, encoding="utf-8").read()

    def test_spec_puts_src_on_path_before_collecting(self):
        """The regression that would have shipped a broken exe.

        Checks executable lines only: the header comment mentions the same path
        and must not be mistaken for the real sys.path insertion.
        """
        code_lines = [
            ln for ln in self.spec.splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")
        ]
        code = "\n".join(code_lines)
        idx_path = code.find('os.path.join(ROOT, "src")')
        idx_collect = code.find("collect_submodules")
        self.assertGreater(idx_path, 0, "spec must add src/ to sys.path")
        self.assertLess(idx_path, idx_collect, "src/ must be on sys.path BEFORE collect_submodules")

    def test_collect_submodules_finds_the_package(self):
        try:
            from PyInstaller.utils.hooks import collect_submodules
        except ImportError:
            self.skipTest("pyinstaller not installed (CI installs it)")

        modules = collect_submodules("aegis_one")
        self.assertGreater(len(modules), 20, "collect_submodules must see the package")
        self.assertTrue(any("code_inspector" in m for m in modules))
        self.assertTrue(any(m.endswith("theme.syntax") for m in modules))

    def test_every_hidden_import_exists(self):
        block = self.spec.split("hiddenimports += [")[1].split("]")[0]
        names = re.findall(r'"([a-z_0-9]+)"', block)
        self.assertGreater(len(names), 5)
        for name in names:
            found = (os.path.isfile(os.path.join(ROOT, name + ".py"))
                     or os.path.isfile(os.path.join(ROOT, "src", name + ".py"))
                     or os.path.isdir(os.path.join(ROOT, "src", name)))
            self.assertTrue(found, f"hidden import '{name}' has no module on disk")

    def test_bundled_data_paths_exist(self):
        for rel in ("assets", "config/app_config.json", "docs", "run_pyside6_ui.py",
                    "assets/icons/aegis-one.ico", "packaging/version_info.txt"):
            self.assertTrue(os.path.exists(os.path.join(ROOT, rel)), rel)

    def test_every_spec_data_source_exists(self):
        """Simulate the spec's `datas` resolution against a clean checkout.

        PyInstaller aborts the whole build with "Unable to find <path> when
        adding binary and data files" if any single data source is missing. That
        happened twice (version_info.txt, config/app_config.json) because both
        were gitignored and existed only on the developer's machine.
        """
        import subprocess

        # every literal path the spec passes as a data source
        literals = re.findall(r'os\.path\.join\(ROOT, "([^"]+)"', self.spec)
        self.assertTrue(literals)
        for rel in literals:
            parts = [p for p in rel.split("/") if p and not p.startswith("{")]
            path = os.path.join(ROOT, *parts)
            if path.endswith(".json") and "app_config" in path:
                # user state: the build must not depend on it
                continue
            self.assertTrue(os.path.exists(path), f"spec data source missing: {rel}")

    def test_default_config_is_shipped_instead_of_user_state(self):
        default_cfg = os.path.join(ROOT, "config", "app_config.default.json")
        self.assertTrue(os.path.isfile(default_cfg),
                        "the build needs a tracked default config")
        import json

        with open(default_cfg, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertIsInstance(data, dict)
        self.assertGreater(len(data), 10)
        # it must not carry the developer's local choices
        self.assertNotIn("quarantine_dir_override", data)
        tracked = subprocess = None  # noqa: F841
        import subprocess

        res = subprocess.run(["git", "ls-files", "--error-unmatch",
                              "config/app_config.default.json"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, "default config must be committed")

    def test_build_inputs_are_not_gitignored(self):
        """The failure that shipped a version-less exe.

        `version_info.txt` lived in build/, which .gitignore excludes, so it was
        never committed: the file existed locally, passed every local test, and
        simply did not exist on the CI runner. Anything the build reads must be
        tracked, not merely present on the developer's disk.
        """
        import subprocess

        for rel in ("aegis_one.spec", "packaging/version_info.txt",
                    "assets/icons/aegis-one.ico", "run_pyside6_ui.py",
                    ".github/workflows/build-release.yml"):
            tracked = subprocess.run(
                ["git", "ls-files", "--error-unmatch", rel],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertEqual(tracked.returncode, 0,
                             f"{rel} is not tracked by git — CI will not have it")

    def test_upx_is_disabled(self):
        self.assertIn("upx=False", self.spec,
                      "UPX packing makes an antivirus build look like packed malware")

    def test_onefile_is_opt_in_not_default(self):
        self.assertIn('os.environ.get("AEGIS_ONEFILE", "0")', self.spec)

    def test_version_resource_is_valid_and_matches_app(self):
        text = open(os.path.join(ROOT, "packaging", "version_info.txt"), encoding="utf-8").read()
        match = re.search(r"filevers=\((\d+), (\d+), (\d+)", text)
        self.assertIsNotNone(match)
        spec_version = ".".join(match.groups())

        from aegis_one.ui.theme import tokens  # noqa: F401  (import sanity)

        app_version = None
        about = open(os.path.join(ROOT, "src", "aegis_one", "ui", "pages", "about.py"),
                     encoding="utf-8").read()
        m = re.search(r'APP_VERSION\s*=\s*"([0-9.]+)"', about)
        if m:
            app_version = m.group(1)
        if app_version:
            self.assertEqual(spec_version, app_version,
                             "installer version must match the version the app reports")


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.yml = open(WORKFLOW, encoding="utf-8").read()

    def test_parses_and_has_expected_jobs(self):
        import yaml

        data = yaml.safe_load(self.yml)
        self.assertEqual(set(data["jobs"]), {"test", "build", "release"})

    def test_build_depends_on_tests(self):
        import yaml

        data = yaml.safe_load(self.yml)
        self.assertIn("test", data["jobs"]["build"]["needs"],
                      "a failing test must block the release build")

    def test_release_only_on_tags(self):
        import yaml

        data = yaml.safe_load(self.yml)
        self.assertIn("startsWith(github.ref, 'refs/tags/v')",
                      data["jobs"]["release"]["if"])

    def test_build_and_test_jobs_run_on_windows(self):
        """The .exe must be linked on Windows; only the publish job may use Linux."""
        import yaml

        data = yaml.safe_load(self.yml)
        for job in ("test", "build"):
            self.assertEqual(data["jobs"][job]["runs-on"], "windows-latest", job)


if __name__ == "__main__":
    unittest.main(verbosity=2)
