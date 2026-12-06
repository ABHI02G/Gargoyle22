"""Explicit systemd controls used by the installed Gargoyle22 launcher."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

SERVICE = 'ssh-guard.service'
CONFIG = '/etc/ssh-brute-force-detector/config.toml'
PYTHON = '/opt/ssh-brute-force-detector/.venv/bin/python'
DROPIN = Path('/etc/systemd/system/ssh-guard.service.d/gargoyle22.conf')


def unit_override(enforce=False):
    return ('[Service]\nExecStart=\nExecStart='+PYTHON+
            ' -I -m ssh_brute_force_detector --config '+CONFIG+
            ' monitor'+(' --enforce' if enforce else '')+'\n')


def main(argv=None):
    parser = argparse.ArgumentParser(description='Configure Gargoyle22 background monitoring.')
    parser.add_argument('action', choices=['startup', 'stop', 'service-status'])
    parser.add_argument('--enforce', action='store_true', help='startup only: enable real firewall bans')
    args = parser.parse_args(argv)
    if args.enforce and args.action != 'startup':
        parser.error('--enforce is only valid with startup')
    if os.geteuid() != 0:
        parser.error('Use the installed /usr/local/bin/gargoyle22 launcher.')
    def run(*cmd):
        subprocess.run(cmd, check=True)
    if args.action == 'service-status':
        return subprocess.run(['systemctl', 'status', '--no-pager', SERVICE]).returncode
    if args.action == 'stop':
        run('systemctl', 'disable', '--now', SERVICE)
        print('Background monitor disabled. Existing firewall bans keep their expiry.')
        return 0
    if args.enforce:
        with open('/dev/tty', 'r+') as tty:
            tty.write('Enable real SSH firewall bans at boot? Type ENFORCE: ');tty.flush()
            if tty.readline().strip() != 'ENFORCE':
                print('Cancelled.');return 1
    # Check using the actual service identity before enabling boot startup.
    run('sudo', '-u', 'sshguard', '--', PYTHON, '-I', '-m', 'ssh_brute_force_detector', '--config', CONFIG, 'check')
    # An owned dashboard monitor must be closed before the service can acquire its lock.
    active = subprocess.run(['systemctl', 'is-active', '--quiet', SERVICE]).returncode == 0
    if not active:
        probe = 'from ssh_brute_force_detector.config import load_config; from ssh_brute_force_detector.locking import RunLock; lock=RunLock(load_config('+repr(CONFIG)+').database); lock.acquire(); lock.close()'
        run('sudo', '-u', 'sshguard', '--', PYTHON, '-I', '-c', probe)
    DROPIN.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if DROPIN.is_symlink():
        raise RuntimeError('Refusing symlink service override')
    temp = DROPIN.with_suffix('.tmp')
    with temp.open('x') as file:
        file.write(unit_override(args.enforce))
    temp.chmod(0o644);temp.replace(DROPIN)
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', SERVICE)
    run('systemctl', 'restart', SERVICE)
    print('Boot startup enabled in '+('ENFORCE' if args.enforce else 'DRY-RUN')+' mode.')
    print('Open gargoyle22 and choose Open dashboard. Do not start a second session monitor.')
    print('Use gargoyle22 service-status to inspect startup and runtime errors.')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f'Service operation failed: {exc}', file=sys.stderr)
        sys.exit(1)
