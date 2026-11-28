# python-vaultwarden2

Python client library for [Vaultwarden](https://github.com/dani-garcia/vaultwarden), the self-hosted password manager server.

Goal: everything a user can do in the web vault, programmatically, with both a sync and an async API.
Server administration (`/admin`) is covered by a separate admin client.

> Status: pre-alpha. The API will change.

## Authentication

- email + master password
- personal API key (`client_id` + `client_secret`) + master password (needed to decrypt the vault)

## Usage

```python
from vaultwarden2 import VaultwardenClient

with VaultwardenClient('https://vault.example.org') as vw:
  vw.login_password('me@example.org', master_password)   # logs in and unlocks
  vault = vw.sync()                                       # the whole vault, decrypted
  for item in vault.ciphers:
    if item.login:
      print(item.name, item.login.username)
```

```python
from vaultwarden2 import AsyncVaultwardenClient

async with AsyncVaultwardenClient('https://vault.example.org') as vw:
  await vw.login_api_key(client_id, client_secret, master_password)
  item = await vw.get_cipher(cipher_id)
```

### Searching

```python
vw.search('github')                                   # name, username, URIs, notes, field names
vw.find_by_uri('https://login.example.com')           # same host; mode='autofill' for autofill rules
vw.sync().get(item_id)                                # lookup by id without a request
```

One-time codes: `item.login.has_totp`, `item.login.totp_code()` (base32, `otpauth://totp`, Steam).

Archived items are hidden from `sync()`, `ciphers()` and searches unless `include_archived=True`.

### Changing the vault

Everyday helpers take an item or its id, and a folder as object, id or name:

```python
item = vw.create_login('GitHub', username='alice', password='s3cr3t',
                       uris=['https://github.com'], folder='Work', fields={'recovery': 'abcd'})
vw.create_note('Wifi', 'SSID: home')
vw.create_card('Visa', number='4111111111111111', exp_month='12', exp_year='2030', code='123')

vw.set_password(item, 'n3w')        # the old password goes to the password history
vw.rename(item, 'GitHub (work)')
vw.move(item, 'Personal')
vw.set_favorite(item)
vw.trash(item); vw.restore(item)
vw.delete(item)                     # permanent

vw.archive(item); vw.unarchive(item)
vw.move_many(items, 'Work'); vw.trash_many(items); vw.archive_many(items)   # validated first, all or nothing sent

item = vw.add_attachment(item, 'id.pdf', pdf_bytes)
pdf = vw.download_attachment(item, item.attachments[0])
```

For full control, work with the models directly; fields this library does not know are preserved:

```python
from dataclasses import replace
from vaultwarden2.models import Cipher, CipherType, Login

item = vw.create_cipher(Cipher(type=CipherType.LOGIN, name='GitHub', login=Login(username='alice')))
item = vw.update_cipher(replace(item, notes='changed'))  # rejected if the server copy is newer
```

### Account

```python
vw.change_master_password(old, new, hint='...')            # atomic, vault data untouched
vw.change_kdf(password, KdfParams.argon2id())
vw.request_email_change('new@example.org', password)
vw.confirm_email_change('new@example.org', password, token)  # token from the mail

setup = vw.begin_totp_setup(password)                       # show setup.uri as QR code
recovery_code = vw.finish_totp_setup(setup, password, code_from_app)
vw.login_password(email, password, two_factor_token=code, two_factor_provider=TwoFactorProvider.AUTHENTICATOR)

vw.devices(); vw.deauthorize_sessions(password)             # log out everywhere
```

### Organizations

```python
org = vw.create_organization('Acme')                      # with a "Default collection"
ops = vw.create_collection(org, 'Ops')
vw.create_login('DB', username='root', password='pw', organization=org, collections=[ops])
vw.move_to_organization(personal_item, org, [ops])         # re-encrypted with the org key, attachments included

vw.invite(org, 'bob@example.org', collections=[CollectionAccess(id=ops.id, read_only=True)])
vw.confirm_member(org, 'bob@example.org')                   # shares the org key with bob
vw.update_member(org, 'bob@example.org', role=OrganizationUserType.ADMIN)
vw.remove_member(org, 'bob@example.org')
```

### Exports and encrypted backups

```python
from vaultwarden2.export import to_export_json
from vaultwarden2.dump import load_dump

json_text = to_export_json(vw.export_organization(org))   # plain JSON export, importable by the web vault

vw.dump_vault('vault.vwdump', passphrase)                     # personal vault, encrypted + compressed
vw.dump_organization(org, 'acme.vwdump', passphrase)
data = load_dump('acme.vwdump', passphrase)                   # back to the JSON export structure
```

Dumps are Argon2id + ChaCha20-Poly1305, compressed with zstd by default (Python 3.14+, or
`pip install python-vaultwarden2[zstd]`; lzma otherwise). Any module with `compress`/`decompress`
can be passed as `compressor=` (e.g. `gzip`, `bz2`, `lzma`).

### Data safety

Writes are built not to lose or corrupt server data unintentionally (deleting is of course deliberate):

- Updating an item uploads that item only. The upload is built from its **current server version**:
  fields you did not change keep their exact ciphertext, only your changes are re-encrypted.
- If someone changed the same field on the server since you read the item, `update_cipher` raises
  `ConflictError` and sends nothing. `update_cipher(item, strict=True)` refuses on *any* server change.
- Every payload is decrypted again and checked before upload; key changes (password, KDF, email) are
  re-derived and checked; moving an item into an organization refuses data it cannot re-encrypt.
- Server data the library cannot interpret is listed in `item.issues`, never modified, and reported:
  each problem on the `vaultwarden2` logger (`logging.warning`), plus one `VaultwardenDataWarning` per read.
- Any refusal raises `UnsafeWriteError` (or its subclass `ConflictError`); nothing has been sent at that point.

### Server administration

```python
from vaultwarden2 import VaultwardenAdmin

with VaultwardenAdmin('https://vault.example.org', admin_token) as admin:
  admin.users(); admin.disable_user('alice@example.org'); admin.organizations()
```

### Security notes

- All encryption happens client-side; the server stores vault contents only encrypted. It still sees
  account and metadata (email, organization and group names, item types, dates, sizes) and the login hash.
- KDF settings sent by the server are checked against the official apps' bounds before any key is derived.
- Organization keys and members' public keys come from the server. A malicious server could substitute them
  (inherent to the protocol); `confirm_member(..., expected_public_key=...)` lets you pin a key.
- Plain `http://` to anything but localhost triggers an `InsecureTransportWarning`.
- Models hide passwords, card numbers, private keys and TOTP secrets from `repr()`.

Accounts with 2FA raise `TwoFactorRequiredError`; log in again with `two_factor_token=...`.
For endpoints not wrapped yet, `request()` sends an authenticated call.

## Documentation

The user guide and API reference live in `docs/` (build with `uv run zensical build`).

## Development

```bash
uv sync --python 3.13
uv run prek install
uv run pytest                    # unit tests; integration tests skip without a server
cp .env_sample .env && docker compose up -d   # local vaultwarden for integration tests
uv run unasyncd                  # regenerate the sync client from the async one
```

The async client (`src/vaultwarden2/_async/`) is the source of truth. The sync client in
`src/vaultwarden2/_sync/` is generated by [unasyncd](https://github.com/provinzkraut/unasyncd); do not edit it by hand.

## License

Apache License 2.0, see [LICENSE](LICENSE).

This project is independent: it is not associated with the Vaultwarden project or with Bitwarden, Inc.
"Bitwarden" is a trademark of Bitwarden, Inc.; it is named only where needed to identify the export format or
protocol details.
