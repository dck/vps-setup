# vps-setup

Small personal Go CLI for day-0 VPS setup after purchase.

It connects as `root`, creates a new sudo user, installs one of your local SSH public keys, hardens SSH access, and verifies that key-based login works before finishing.

Every step is idempotent, so a run that dies halfway can be repeated as long as root login still works.

## Personal use

This tool is written for my own workflow and assumptions. Use it as-is, review the code before running it, and adapt it if your server defaults differ.

## Usage

```bash
go run .
```

You will be prompted for:

- server host or IP
- root password
- new username
- new user password
- which local `~/.ssh/*.pub` key to install

The matching private key is resolved before anything is changed on the server: a key held by `ssh-agent` is used if it matches, otherwise the file next to the `.pub` (prompting for a passphrase if needed). A key it cannot use fails the run before root login is disabled.

The tool then:

1. creates the user and adds it to `sudo` (or `wheel`)
2. installs the selected SSH public key
3. writes the hardening directives to `/etc/ssh/sshd_config.d/00-vps-setup.conf` where the distro supports drop-ins, otherwise to `sshd_config` itself
4. checks `sshd -T` to confirm sshd actually resolved those values, then restarts SSH
5. verifies login with the new user, rolling back the config if it fails
