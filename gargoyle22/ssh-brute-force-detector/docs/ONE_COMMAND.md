# Install and launch Gargoyle22

Supported installer target: Ubuntu/Debian Linux running systemd, Python 3.11+.
Requires sudo access, internet access to Ubuntu/Debian package repositories, and an
existing OpenSSH server. The dashboard needs a terminal of at least 80 x 24.
Default service/log unit: ssh.service; default protected SSH port: 22.

## Download, extract, install and open

Download the complete `gargoyle22.zip` from this project's GitHub Releases.
Do not choose GitHub's automatically generated “Source code” ZIP.
In the folder containing the download, run this single command:

```sh
unzip gargoyle22.zip -d gargoyle22-install && bash gargoyle22-install/ssh-brute-force-detector/install.sh
```

Use a fresh extraction directory for each upgrade. The installer asks for sudo
and, on the first installation, your management IP/CIDR. In the two-VM lab use
192.168.56.1 (Windows), NOT 192.168.56.101 (test client).
The installer opens the console after installation. Choose Start dry-run first.
It does not automatically enable enforcement or boot startup.

Once the release has been published, replace OWNER/REPO in this one-line download
command with the real GitHub repository (the URL is a template, not a published release):

```sh
curl -fL https://github.com/OWNER/REPO/releases/latest/download/gargoyle22.zip -o gargoyle22.zip && unzip gargoyle22.zip -d gargoyle22-install && bash gargoyle22-install/ssh-brute-force-detector/install.sh
```

`curl` and `unzip` must be installed to use the download command. The installer
installs python3-venv, nftables and sudo, installs the bundled wheel offline, creates
the service account, configures journal access and the restricted helper, and installs
a system-wide launcher. It uses the distribution's Python; no pip download is needed.
Run `bash install.sh --no-launch` to install without opening the console.

## Everyday use

```sh
gargoyle22
```

This opens the console using the deployed profile and service account. Administrative
users may be asked for their sudo password. Ordinary users are not granted general
passwordless sudo. No shell activation, cd, or Python command is needed.

## Automatic startup

First leave any dashboard-owned monitor using Q. Then:

```sh
gargoyle22 startup
```

This explicitly selects DRY-RUN, starts monitoring now, and enables it at Linux boot.
Open `gargoyle22` and choose **Open dashboard** to attach. Closing an attached
dashboard leaves the service running. Do not start a second monitor for the same DB.

For real blocking, after reviewing the allowlists and testing dry-run:

```sh
gargoyle22 startup --enforce
```

Type ENFORCE when prompted. This selects actual firewall enforcement at boot.
Use `gargoyle22 startup` again to switch the service back to dry-run. Existing
firewall bans retain their expiry; switching modes does not flush them.

```sh
gargoyle22 service-status
gargoyle22 stop
```

`stop` stops monitoring and disables boot startup; it does not flush current bans.
Status exposes systemd errors if startup prerequisites or helper policy checks fail.
Startup configuration is not a guarantee of protection: verify logs and a real test
connection from your isolated client VM.

## Existing installations and custom SSH ports

Existing config.toml, firewall.toml and the database are preserved. If upgrading
an active ssh-guard service, installation briefly stops and then restarts it.
Existing systemd overrides remain. Installation does not change its configured mode.
Manual dashboard monitors should be closed before upgrading.

Paths:
- Application: /opt/ssh-brute-force-detector/.venv
- Profile: /etc/ssh-brute-force-detector/config.toml
- Independent privileged policy: /etc/ssh-brute-force-detector/firewall.toml
- Data: /var/lib/ssh-brute-force-detector
- Service: ssh-guard.service
- Launcher: /usr/local/bin/gargoyle22

Custom SSH ports require updating `ports` in the root-owned firewall.toml. Keep the
trusted management networks in both config.toml and firewall.toml. Existing policies
are never silently rewritten by the installer. Dashboard forms create new profiles;
they do not bypass root policy or modify protected system files.

## Release validation

The bundled automated tests and installed-wheel terminal smoke checks are run before
packaging. The new apt/systemd installation must also be tested on your Ubuntu VM:
install, open the dashboard, enable dry-run startup, reboot, inspect service-status,
attach the dashboard, and then repeat your isolated enforcement/expiry test.
Earlier blocking/expiry screenshots validate the previous release; they do not
replace this release's VM installation and reboot test.
