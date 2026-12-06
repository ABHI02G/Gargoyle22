"""Install the bundled wheel, preserve user configuration, launch the console."""
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def run(*args):
    subprocess.run(args, check=True)


def main():
    if os.geteuid() != 0:
        raise SystemExit('Run bash install.sh; administrator access is required.')
    source = Path(sys.argv[1]).resolve()
    wheels = list((source / 'dist').glob('ssh_brute_force_detector-*-py3-none-any.whl'))
    if len(wheels) != 1:
        raise SystemExit('Use the complete release ZIP (with one bundled wheel), not GitHub Source code ZIP.')
    if not shutil.which('apt-get') or not Path('/run/systemd/system').exists():
        raise SystemExit('This installer requires Ubuntu/Debian with systemd.')
    etc = Path('/etc/ssh-brute-force-detector')
    config = etc / 'config.toml'
    policy = etc / 'firewall.toml'
    management = None
    if not config.exists() or not policy.exists():
        print('Enter the trusted administrator IP/CIDR (not the test attacker IP).')
        with open('/dev/tty', 'r+') as tty:
            tty.write('Management IP/CIDR: '); tty.flush()
            management = str(ipaddress.ip_network(tty.readline().strip(), strict=False))
        net = ipaddress.ip_network(management)
        if net.prefixlen == 0 or net.is_loopback or net.is_unspecified or net.is_multicast:
            raise SystemExit('Use a specific non-loopback management address/network.')
    run('apt-get', 'update')
    run('apt-get', 'install', '-y', 'python3-venv', 'nftables', 'sudo')
    if subprocess.run(['id', 'sshguard'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
        run('useradd', '--system', '--user-group', '--home-dir', '/var/lib/ssh-brute-force-detector', '--shell', '/usr/sbin/nologin', 'sshguard')
    run('usermod', '-aG', 'systemd-journal', 'sshguard')
    run('install', '-d', '-o', 'sshguard', '-g', 'sshguard', '-m', '0700', '/var/lib/ssh-brute-force-detector')
    run('install', '-d', '-o', 'root', '-g', 'root', '-m', '0755', str(etc), '/opt/ssh-brute-force-detector')
    # Reject redirected destinations rather than modifying their targets.
    for path in (config, policy, Path('/opt/ssh-brute-force-detector/.venv')):
        if path.is_symlink():
            raise SystemExit(f'Refusing symlink destination: {path}')
    active = subprocess.run(['systemctl', 'is-active', '--quiet', 'ssh-guard.service']).returncode == 0
    if active:
        run('systemctl', 'stop', 'ssh-guard.service')
    try:
        venv = '/opt/ssh-brute-force-detector/.venv'
        run('python3', '-m', 'venv', venv)
        run(venv+'/bin/python', '-I', '-m', 'pip', 'install', '--no-index', '--no-deps', '--force-reinstall', str(wheels[0]))
        trusted = json.dumps(['127.0.0.0/8', '::1/128', management])
        if not config.exists():
            content = (source/'examples/config.toml').read_text().replace('source = "file"', 'source = "journal"').replace('database = "../state/detector.sqlite3"', 'database = "/var/lib/ssh-brute-force-detector/detector.sqlite3"').replace('["127.0.0.0/8", "::1/128"]', trusted)
            config.write_text(content);config.chmod(0o644)
        if not policy.exists():
            policy.write_text(f'ports = [22]\nallowlist = {trusted}\nmax_ban_seconds = 86400\n');policy.chmod(0o600)
        run('visudo', '-cf', str(source/'deploy/ssh-guard.sudoers'))
        for rel, dest, mode in [('ssh-guard.sudoers','/etc/sudoers.d/ssh-guard','0440'),('ssh-guard.service','/etc/systemd/system/ssh-guard.service','0644'),('gargoyle22','/usr/local/bin/gargoyle22','0755')]:
            run('install', '-o', 'root', '-g', 'root', '-m', mode, str(source/'deploy'/rel), dest)
        run('systemctl', 'daemon-reload')
    finally:
        if active:
            run('systemctl', 'start', 'ssh-guard.service')
    print('Installed. Run gargoyle22 to open the console. Run gargoyle22 startup to enable dry-run at boot.')
    if '--no-launch' not in sys.argv:
        os.chdir('/var/lib/ssh-brute-force-detector')
        run('sudo', '-u', 'sshguard', '--', venv+'/bin/python', '-I', '-m', 'ssh_brute_force_detector', '--config', str(config), 'ui')


if __name__ == '__main__':
    main()
