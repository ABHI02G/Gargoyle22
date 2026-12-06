"""Exercise installation decisions without running apt or modifying the host."""
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('gargoyle_installer', Path(__file__).resolve().parents[1]/'deploy/install.py')
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


class InstallerTests(unittest.TestCase):
    def exercise(self, existing):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); source=base/'release'; source.mkdir()
            (source/'dist').mkdir(); (source/'dist/ssh_brute_force_detector-0.6.0-py3-none-any.whl').touch()
            (source/'examples').mkdir()
            original=Path(__file__).resolve().parents[1]
            (source/'examples/config.toml').write_text((original/'examples/config.toml').read_text())
            def mapped(value):
                value=Path(value)
                if str(value).startswith(str(base)):return value
                return base/'root'/str(value).lstrip('/')
            mapped('/run/systemd/system').mkdir(parents=True)
            etc=mapped('/etc/ssh-brute-force-detector');etc.mkdir(parents=True)
            if existing:
                (etc/'config.toml').write_text('existing config')
                (etc/'firewall.toml').write_text('existing policy')
            calls=[]
            def fake_run(*args):calls.append(args)
            tty=io.StringIO('192.168.56.1\n')
            # Installer writes the prompt before reading. A separate stream simulates tty input.
            class TTY:
                def __enter__(self):return self
                def __exit__(self,*args):pass
                def write(self,*args):pass
                def flush(self):pass
                def readline(self):return tty.readline()
            with patch.object(installer,'Path',side_effect=mapped), patch.object(installer,'run',side_effect=fake_run), patch.object(installer.os,'geteuid',return_value=0), patch.object(installer.shutil,'which',return_value='/usr/bin/apt-get'), patch.object(installer.subprocess,'run',return_value=SimpleNamespace(returncode=1)), patch.object(installer,'open',return_value=TTY(),create=True), patch.object(sys,'argv',['install.py',str(source),'--no-launch']):
                installer.main()
            config=(etc/'config.toml').read_text();policy=(etc/'firewall.toml').read_text()
            self.assertTrue(any('install' in call and '--no-index' in call for call in calls))
            self.assertFalse(any('enable' in call for call in calls))
            if existing:
                self.assertEqual(config,'existing config');self.assertEqual(policy,'existing policy')
            else:
                self.assertIn('source = "journal"',config)
                self.assertIn('192.168.56.1/32',config);self.assertIn('192.168.56.1/32',policy)
                self.assertEqual((etc/'firewall.toml').stat().st_mode & 0o777,0o600)

    def test_fresh_installer_sets_management_allowlists_without_enabling_service(self):self.exercise(False)
    def test_upgrade_preserves_configuration_and_policy(self):self.exercise(True)
