# python-vaultwarden2

A Python client library for [Vaultwarden](https://github.com/dani-garcia/vaultwarden), the
self-hosted password manager server. It covers what a user does in the web vault (vault items,
folders, attachments, organizations, account settings) plus server administration, from scripts and
services, with a **sync** and an **async** API. Not covered yet: Sends, emergency access, and two-step login
methods other than authenticator apps and recovery codes.

- All encryption happens on your machine, as in the official apps: the server stores vault
  contents only encrypted. It does see account and metadata such as your email address, organization and
  group names, item types, dates and file sizes, and the hash used for logging in.
- Writes are built to **never lose or corrupt data on the server** (see [Changing the vault](guide/writing.md)).
- Typed, immutable models; works on Python 3.11 to 3.15.

!!! warning "Pre-alpha"
    The API may still change between releases.

## Installation

```bash
pip install python-vaultwarden2
```

Optional extras:

| Extra  | Adds                                                                  |
|--------|-----------------------------------------------------------------------|
| `zstd` | zstd compression for encrypted backups on Python < 3.14 (built in from 3.14) |
| `psl`  | Base-domain matching in `find_by_uri(mode='autofill')` |

```bash
pip install "python-vaultwarden2[zstd,psl]"
```

## A first look

```python
from vaultwarden2 import VaultwardenClient

with VaultwardenClient('https://vault.example.org') as vw:
  vw.login_password('me@example.org', master_password)
  for item in vw.search('github'):
    print(item.name, item.login.username if item.login else '')
```

Continue with [Getting started](guide/getting-started.md).

## Terms

"Official apps" means the web vault and the browser, desktop and mobile apps that connect to a vaultwarden
server. This library follows their behaviour (encryption, TOTP codes, URI matching) so that data stays
readable there.

This project is independent: it is not associated with the Vaultwarden project or with Bitwarden, Inc.
"Bitwarden" is a trademark of Bitwarden, Inc.; it is named only where needed to identify the export format or
protocol details.
