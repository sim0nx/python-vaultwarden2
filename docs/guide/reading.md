# Reading and searching

## The whole vault

```python
vault = vw.sync()
vault.profile.email
vault.folders            # Folder(id, name)
vault.ciphers            # items (personal and organization)
vault.collections, vault.organizations
vault.get(item_id)       # look up an item by id, no request
```

Archived items are left out unless you ask for them: `vw.sync(include_archived=True)`. Items in the trash
are included; check `item.is_deleted`.

## Single items and lists

```python
vw.get_cipher(item_id)     # one item, fresh from the server
vw.ciphers()               # all items (raises CryptoError if one cannot be decrypted; sync() skips such items)
vw.folders(), vw.get_folder(folder_id)
vw.organizations(), vw.collections()
```

## Items

Every item is a frozen `Cipher`. Depending on `item.type` one of these is set:

| `CipherType`                          | attribute                       |
|---------------------------------------|---------------------------------|
| `LOGIN`                               | `item.login` (username, password, totp, uris, passkeys) |
| `SECURE_NOTE`                         | `item.notes`, `item.secure_note_type` |
| `CARD`                                | `item.card`                      |
| `IDENTITY`                            | `item.identity`                  |
| `SSH_KEY`                             | `item.ssh_key`                   |
| `BANK_ACCOUNT`, `DRIVERS_LICENSE`, `PASSPORT`, future types | `item.data` (decrypted dict) |

Common to all: `name`, `notes`, `folder_id`, `favorite`, `fields` (custom fields), `password_history`,
`attachments`, `organization_id`, `collection_ids`, dates, `is_deleted`, `is_archived`.

Secrets (passwords, card numbers and codes, SSN, passport and license numbers, private keys, TOTP seeds,
custom field values, password history) are hidden from `repr()` so they do not end up in logs or tracebacks.

## One-time codes (TOTP)

Logins can store a TOTP seed (`item.login.totp`). The library computes the codes locally:

```python
login = vw.get_cipher(item_id).login
if login.has_totp:
  code = login.totp_code()
  print(code.code, f'valid for {code.remaining}s')   # str(code) is the code as well
```

Seeds are parsed with the same rules as the official apps, so the codes match theirs (checked against their
SDK's test vectors): plain base32 secrets (characters outside the base32 alphabet are ignored),
`otpauth://totp/...` URIs (SHA-1/256/512; unknown algorithms fall back to SHA-1; up to 10 digits; any period
of at least one second) and Steam Guard (`steam://...`). Unlike the official apps, counter-based `otpauth://hotp`
seeds are refused, since a time-based code for them would never be valid. A missing seed, an HOTP seed or an
`otpauth://` URI without secret raises `TotpError`; secrets never appear in messages or `repr()`.
For any seed string: `from vaultwarden2.totp import totp_code, parse_totp`.

## Searching

The server cannot search encrypted data, so search runs locally:

```python
vw.search('git')                                 # name, username, URIs, notes, custom field names
vw.find_by_uri('https://login.example.com/x')    # items with a URI on exactly this host
vw.find_by_uri('https://login.example.com', mode='autofill')   # each item's own match rule, like autofill
```

Passwords and hidden values are never searched. Archived and trashed items are skipped unless you pass
`include_archived=True` / `include_deleted=True`. The functions are also available on any list of items:

```python
from vaultwarden2.search import search, find_by_uri

vault = vw.sync()
find_by_uri(vault.ciphers, 'github.com')
```

`mode='autofill'` applies the stored match setting of each URI (host, starts with, exact, regular
expression, never). URIs without a setting use base-domain matching, the official apps' default (users can
change that default in their client settings, and organizations by policy; this library does not know such
changes). Base-domain matching needs the `psl` extra; without it, hosts are compared exactly and a warning is
logged.

Lookups read URLs the way browsers do where Python's URL parser differs: a backslash counts as `/` in web
addresses, so `https://evil.example\@github.com/` is a page on `evil.example` and finds no GitHub login.
Regular-expression rules come from vault data that other organization members may write, so each one may take
at most 0.1 seconds per URL (`vaultwarden2.search.REGEX_TIMEOUT`); a slower rule counts as no match and a warning
is logged.

## Data the library cannot interpret

If the server returns something unexpected (a field of the wrong type, an item in an unknown encryption
format), reading still works: undecryptable items are skipped and listed in `vault.undecryptable`, and
parts of an item that cannot be interpreted are listed in `item.issues`. Both are reported, see
[Errors, logging and async](errors-and-async.md). Such data is never modified by this library.
