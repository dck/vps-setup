# vps-setup

Small personal Go CLI for day-0 VPS setup after purchase.

It connects as `root`, creates a new sudo user, installs one of your local SSH public keys, hardens SSH access, and verifies that key-based login works before finishing.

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

The tool then:

1. creates the user and adds it to sudo
2. installs the selected SSH public key
3. updates `sshd_config`
4. validates and restarts SSH
5. verifies login with the new user
