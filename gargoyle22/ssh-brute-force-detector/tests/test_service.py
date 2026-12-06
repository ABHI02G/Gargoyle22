import unittest
from unittest.mock import patch
from ssh_brute_force_detector import service


class ServiceTests(unittest.TestCase):
    def test_boot_mode_explicit_and_isolated(self):
        dry = service.unit_override()
        self.assertNotIn('--enforce', dry)
        self.assertIn('ExecStart=\nExecStart=', dry)
        self.assertIn(' -I -m ssh_brute_force_detector ', dry)
        self.assertTrue(service.unit_override(True).endswith(' monitor --enforce\n'))

    @patch('ssh_brute_force_detector.service.subprocess.run')
    def test_unprivileged_does_not_mutate(self, run):
        with patch('os.geteuid', return_value=1000):
            with self.assertRaises(SystemExit):
                service.main(['startup'])
        run.assert_not_called()

    @patch('ssh_brute_force_detector.service.subprocess.run')
    def test_stop_disables_service_without_flushing_firewall(self, run):
        with patch('os.geteuid', return_value=0):
            self.assertEqual(service.main(['stop']), 0)
        run.assert_called_once_with(('systemctl', 'disable', '--now', service.SERVICE), check=True)

    def test_failed_preflight_does_not_enable_boot(self):
        import subprocess
        with patch('os.geteuid', return_value=0), patch.object(service.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'check')) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                service.main(['startup'])
        self.assertEqual(run.call_count, 1)
        self.assertIn('check', run.call_args.args[0])

    def test_default_startup_writes_dry_run_and_enables_unit(self):
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'service.d/gargoyle22.conf'
            with patch('os.geteuid', return_value=0), patch.object(service, 'DROPIN', target), patch.object(service.subprocess, 'run', return_value=SimpleNamespace(returncode=1)) as run:
                self.assertEqual(service.main(['startup']), 0)
            self.assertNotIn('--enforce', target.read_text())
            commands=[call.args[0] for call in run.call_args_list]
            self.assertIn(('systemctl', 'enable', service.SERVICE), commands)
            self.assertIn(('systemctl', 'restart', service.SERVICE), commands)
