# python-vaultwarden2

[![Tests](https://github.com/sim0nx/python-vaultwarden2/actions/workflows/ci.yml/badge.svg)](https://github.com/sim0nx/python-vaultwarden2/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/python-vaultwarden2)](https://pypi.org/project/python-vaultwarden2/)
[![Python versions](https://img.shields.io/pypi/pyversions/python-vaultwarden2)](https://pypi.org/project/python-vaultwarden2/)
[![Documentation](https://readthedocs.org/projects/python-vaultwarden2/badge/?version=latest)](https://python-vaultwarden2.readthedocs.io/en/latest/)

Python client library for [Vaultwarden](https://github.com/dani-garcia/vaultwarden), the self-hosted password manager server.

Goal: everything a user can do in the web vault, programmatically, with both a sync and an async API.
Server administration (`/admin`) is covered by a separate admin client.

> Status: pre-alpha. The API will change.

## Features

- Login with email and master password, or with the personal API key (plus the master password to decrypt)
- Reading, searching and changing vault items, folders and attachments; TOTP codes from stored seeds
- Organizations: collections, members, groups, policies
- Account settings: master password, KDF, email, two-step login (authenticator app, recovery code), devices
- JSON exports and encrypted, compressed backup files
- Server administration through the admin panel
- All encryption on the client; writes are built never to lose or corrupt data on the server

## Documentation

The [documentation](https://python-vaultwarden2.readthedocs.io/en/latest/) has the user guide, the API reference and the
[development setup](https://python-vaultwarden2.readthedocs.io/en/latest/development/). Start with [Getting started](https://python-vaultwarden2.readthedocs.io/en/latest/guide/getting-started/).

## License

Apache License 2.0, see [LICENSE](LICENSE).

This project is independent: it is not associated with the Vaultwarden project or with Bitwarden, Inc.
"Bitwarden" is a trademark of Bitwarden, Inc.
