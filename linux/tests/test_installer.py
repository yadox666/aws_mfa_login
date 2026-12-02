from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest


LINUX_DIR = pathlib.Path(__file__).resolve().parents[1]
INSTALLER = LINUX_DIR / "install.sh"
UUID = "aws-mfa-login@local"


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temporary.name)
        self.home = self.root / "home"
        self.data_home = self.root / "share"
        self.bin_dir = self.root / "bin"
        self.home.mkdir()
        self.bin_dir.mkdir()
        self._write_command(
            "gnome-shell",
            '#!/usr/bin/env bash\nprintf "%s\\n" "GNOME Shell 48.7"\n',
        )
        self._write_command(
            "gnome-extensions",
            "#!/usr/bin/env bash\nexit 0\n",
        )
        self._write_command(
            "python3",
            (
                "#!/usr/bin/env bash\n"
                'if [[ "$#" -eq 1 && "$1" == "-" ]]; then\n'
                "  cat >/dev/null\n"
                "  exit 0\n"
                "fi\n"
                f'exec "{sys.executable}" "$@"\n'
            ),
        )
        self.environment = os.environ.copy()
        self.environment.update(
            {
                "HOME": str(self.home),
                "XDG_DATA_HOME": str(self.data_home),
                "XDG_SESSION_TYPE": "wayland",
                "PATH": os.pathsep.join(
                    [
                        str(self.bin_dir),
                        "/usr/local/bin",
                        "/usr/bin",
                        "/bin",
                    ]
                ),
            }
        )

    def tearDown(self):
        self.temporary.cleanup()

    def _write_command(self, name: str, body: str) -> None:
        path = self.bin_dir / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)

    def _run(self, *arguments: str, check: bool = True):
        result = subprocess.run(
            ["bash", str(INSTALLER), *arguments],
            cwd=LINUX_DIR,
            env=self.environment,
            check=False,
            capture_output=True,
            text=True,
        )
        if check and result.returncode:
            self.fail(
                f"installer failed ({result.returncode})\n"
                f"stdout:\n{result.stdout}\n"
                f"stderr:\n{result.stderr}"
            )
        return result

    @property
    def target(self) -> pathlib.Path:
        return (
            self.data_home
            / "gnome-shell"
            / "extensions"
            / UUID
        )

    @property
    def desktop_file(self) -> pathlib.Path:
        return (
            self.data_home
            / "applications"
            / "com.github.yadox666.AWSMFALogin.desktop"
        )

    def test_metadata_supports_debian_13_shell(self):
        metadata = json.loads(
            (LINUX_DIR / UUID / "metadata.json").read_text(encoding="utf-8")
        )
        self.assertIn("48", metadata["shell-version"])
        self.assertEqual(
            metadata["shell-version"],
            ["46", "47", "48", "49", "50", "51"],
        )

    def test_unsupported_shell_is_rejected_before_install(self):
        self._write_command(
            "gnome-shell",
            '#!/usr/bin/env bash\nprintf "%s\\n" "GNOME Shell 45.9"\n',
        )

        result = self._run("--no-deps", check=False)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsupported", result.stderr)
        self.assertFalse(self.target.exists())

    def test_install_check_update_and_uninstall(self):
        installed = self._run("--no-deps")
        self.assertIn("supported", installed.stdout)
        self.assertTrue(self.target.is_dir())
        self.assertTrue(self.desktop_file.is_file())

        current = self._run("--check", "--no-deps")
        self.assertIn("Status: up to date.", current.stdout)

        changed_file = self.target / "extension.js"
        changed_file.write_text(
            changed_file.read_text(encoding="utf-8") + "\n// changed\n",
            encoding="utf-8",
        )
        stale = self._run("--check", "--no-deps", check=False)
        self.assertEqual(stale.returncode, 1)
        self.assertIn("reinstall required", stale.stdout)

        updated = self._run("--no-deps")
        self.assertIn("Installed extension:", updated.stdout)
        self.assertNotIn(
            "// changed",
            changed_file.read_text(encoding="utf-8"),
        )

        aws_dir = self.home / ".aws"
        aws_dir.mkdir()
        credentials = aws_dir / "credentials"
        credentials.write_text("[test]\n", encoding="utf-8")
        self._run("--uninstall")
        self.assertFalse(self.target.exists())
        self.assertFalse(self.desktop_file.exists())
        self.assertTrue(credentials.exists())


if __name__ == "__main__":
    unittest.main()
