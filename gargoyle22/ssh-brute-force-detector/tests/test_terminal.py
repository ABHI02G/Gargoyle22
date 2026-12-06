import contextlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from ssh_brute_force_detector.config import Config, load_config
from ssh_brute_force_detector.storage import Store
from ssh_brute_force_detector.terminal import clean, snapshot, write_config, setup, MonitorSession, rows_for
from ssh_brute_force_detector.cli import main

ROOT = Path(__file__).resolve().parents[1]


class TerminalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / 'state.sqlite3'
        self.config = Config(database=str(self.db))

    def tearDown(self):
        self.temp.cleanup()

    def make_store(self):
        store = Store(str(self.db))
        with store.transaction():
            store.health('monitor', {'state':'running','mode':'enforce'})
            store.health('heartbeat_at',100)
            store.count('detections',2)
        return store

    def test_missing_database_not_created(self):
        with self.assertRaisesRegex(ValueError,'No database'):
            snapshot(self.config)
        self.assertFalse(self.db.exists())

    def test_snapshot_concurrent_wal_and_stale_health(self):
        store=self.make_store()
        try:
            before=store.conn.total_changes
            data=snapshot(self.config,now=105)
            self.assertEqual(data['monitor_state'],'recent heartbeat')
            self.assertEqual(data['counters']['detections'],2)
            self.assertEqual(snapshot(self.config,now=120)['monitor_state'],'STALE heartbeat')
            self.assertEqual(store.conn.total_changes,before)
            with store.transaction():
                store.health('monitor', {'state':'stopped','mode':'enforce'})
            self.assertEqual(snapshot(self.config,now=105)['monitor_state'],'stopped')
        finally:store.close()

    def test_unknown_schema_not_rewritten(self):
        c=sqlite3.connect(self.db);c.execute('PRAGMA user_version=99');c.close()
        with self.assertRaisesRegex(ValueError,'schema'):
            snapshot(self.config)
        c=sqlite3.connect(self.db)
        self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],99);c.close()

    def test_ban_count_excludes_expired_and_pending(self):
        store=self.make_store()
        try:
            with store.transaction():
                for ip,state,end in [('192.0.2.1','active',200),('192.0.2.2','active',99),('192.0.2.3','pending',200)]:
                    store.conn.execute('INSERT INTO bans VALUES(?,?,?,?,?,?,NULL)',(ip,'enforce',state,90,end,'reason'))
            data=snapshot(self.config,now=110)
            self.assertEqual(data['current_bans'],1)
            self.assertEqual(len(data['bans']),3)
        finally:store.close()

    def write(self, **overrides):
        values=dict(source='journal',log_path='/var/log/auth.log',journal_unit='ssh.service',database='./state/db.sqlite3',threshold=5,window=600,duration=60,management='192.168.56.1')
        values.update(overrides)
        return write_config(self.root/'config.toml',**values)

    def test_wizard_roundtrip_quoting_and_management(self):
        path=self.write(log_path='a"b\\c',source='file')
        config=load_config(path)
        self.assertTrue(config.allows('192.168.56.1'))
        self.assertFalse(config.allows('192.168.56.101'))
        self.assertEqual(config.ban_seconds,60)
        self.assertEqual(config.database,str(self.root/'state/db.sqlite3'))
        self.assertIn('a"b\\c',config.path)

    def test_setup_refuses_overwrite_and_invalid_rules(self):
        for values in [{'threshold':0},{'management':'0.0.0.0/0'},{'management':'not-an-ip'}]:
            with self.assertRaises(ValueError):self.write(**values)
            self.assertFalse((self.root/'config.toml').exists())
        path=Path(self.write());before=path.read_bytes()
        with self.assertRaises(FileExistsError):self.write()
        self.assertEqual(path.read_bytes(),before)

    def test_setup_form_validates_and_saves_profile(self):
        from ssh_brute_force_detector.terminal import setup_form
        values=dict(path=str(self.root/'config.toml'),source='journal',unit='ssh.service',
                    log='/var/log/auth.log',database='./state/db.sqlite3',threshold='5',
                    window='600',duration='60',management='192.168.56.1')
        def submit(*args,**kwargs):return kwargs['on_submit'](values)
        with patch('ssh_brute_force_detector.dialogs.form',side_effect=submit):
            result=setup_form(None,None,None)
        self.assertEqual(load_config(result).allowlist[-1],'192.168.56.1/32')

    def test_terminal_escape_sanitization_and_filter(self):
        self.assertNotIn('\x1b',clean('\x1b[2J\n\tbad'))
        store=self.make_store()
        try:
            with store.transaction():
                store.audit('ban','\x1b[2J forged\nline',100,ip='192.0.2.1')
            data=snapshot(self.config,now=110)
            header,rows=rows_for(data,2,'192.0.2.1')
            self.assertEqual(len(rows),1)
            self.assertNotIn('\x1b',rows[0]);self.assertNotIn('\n',rows[0])
            self.assertEqual(rows_for(data,2,'no match')[1],[])
        finally:store.close()

    def test_once_and_noninteractive_error(self):
        store=self.make_store();store.close()
        config=self.root/'inspect.toml';config.write_text('[monitor]\ndatabase="state.sqlite3"\n')
        output=io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(['--config',str(config),'dashboard','--once']),0)
        self.assertEqual(json.loads(output.getvalue())['mode'],'enforce')
        with patch('sys.stdin.isatty',return_value=False),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(['ui']),1)

    @unittest.skipUnless(sys.platform=='linux','Linux monitoring')
    def test_owned_monitor_shutdown(self):
        (self.root/'auth.log').write_text('')
        config=self.root/'monitor.toml'
        config.write_text('[monitor]\npath="auth.log"\ndatabase="state.sqlite3"\npoll_seconds=0.05\n')
        session=MonitorSession(str(config))
        try:
            deadline=time.monotonic()+5
            while not any('monitor_started' in line for line in session.output()):
                self.assertIsNone(session.process.poll(),session.output())
                if time.monotonic()>deadline:self.fail('monitor startup timeout')
                time.sleep(.02)
        finally:session.close()
        self.assertEqual(session.process.returncode,0)
        self.assertEqual(snapshot(self.config)['monitor_state'],'stopped')

    @unittest.skipUnless(sys.platform=='linux','PTY requires Linux')
    def test_real_curses_tabs_resize_and_quit(self):
        import fcntl
        import pty
        import select
        import struct
        import termios
        store=self.make_store();store.close()
        config=self.root/'inspect.toml';config.write_text('[monitor]\ndatabase="state.sqlite3"\n')
        master,slave=pty.openpty()
        fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',30,110,0,0))
        env=dict(os.environ,TERM='xterm-256color')
        proc=subprocess.Popen([sys.executable,'-m','ssh_brute_force_detector','--config',str(config),'dashboard'],cwd=ROOT,stdin=slave,stdout=slave,stderr=slave,env=env)
        os.close(slave)
        captured=b''
        def read_until(marker):
            nonlocal captured
            deadline=time.monotonic()+5
            while marker not in captured:
                if select.select([master],[],[],.1)[0]:
                    try:captured+=os.read(master,65536)
                    except OSError:break
                if time.monotonic()>deadline:break
            self.assertIn(marker,captured)
        try:
            read_until(b'Dashboard')
            os.write(master,b'3');read_until(b'ACTION')
            os.write(master,b'0');read_until(b'Recent events')
            os.write(master,b'4');read_until(b'DIAGNOSTICS')
            os.write(master,b'/192.0.2.1\n\n')
            time.sleep(.15)
            fcntl.ioctl(master,termios.TIOCSWINSZ,struct.pack('HHHH',10,45,0,0))
            import signal
            proc.send_signal(signal.SIGWINCH)
            read_until(b'enlarge terminal')
            os.write(master,b'q');proc.wait(timeout=5)
            self.assertEqual(proc.returncode,0,captured)
        finally:
            if proc.poll() is None:proc.kill();proc.wait()
            os.close(master)
