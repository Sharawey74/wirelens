# Security

## Scope

WireLens is a teaching lab. Every script reads and writes only local files that
the lab's own generators create in `artifacts/`. Nothing is captured from a
network interface, and nothing is sent over the network.

## Data

All credentials in the generated capture (usernames, passwords, Basic-auth
strings, hostnames such as `vault.lab.local`) are **fake lab values**. They do
not belong to any real account or system.

## Privileges

No root or `sudo` is needed to run the lab. The runner will refuse to run as root.
(`sudo` is only used once, to install OS packages such as `python3-venv`.)

## Repository rules

Never commit:

- tokens, API keys or passwords
- `.env` / `.env.*` files
- private keys or certificates (`*.key`, `*.pem`)
- screen recordings (`*.mp4`, `*.mkv`, `*.mov`)
- virtual environments (`.venv/`) or generated `.bin` files

These are covered by `.gitignore`. Before taking screenshots or recording,
make sure no tokens, passwords, emails or notifications are visible.

## Reporting

This is private coursework. Report any problem directly to the repository owner.
