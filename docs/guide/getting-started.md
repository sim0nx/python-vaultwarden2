# Getting started

## Connect and log in

```python
from vaultwarden2 import VaultwardenClient

vw = VaultwardenClient('https://vault.example.org')
vw.login_password('me@example.org', master_password)   # logs in *and* unlocks the vault
...
vw.close()
```

Use the client as a context manager to close the connection pool automatically:

```python
with VaultwardenClient('https://vault.example.org') as vw:
  vw.login_password('me@example.org', master_password)
```

Logging in derives your keys locally (this takes a moment, by design) and unlocks the vault, so
decrypted items are available right away. The master password itself is never sent (only a hash derived
from it) and never stored; the client keeps the unlocked keys in memory until `logout()`.

## Read something

```python
vault = vw.sync()                          # the whole vault, decrypted, in one request (archived items only with include_archived=True)
for item in vault.ciphers:
  print(item.type.name, item.name)

item = vw.get_cipher(item_id)              # one item, fresh from the server
github = vw.search('github')               # local search
```

## Change something

```python
item = vw.create_login('GitHub', username='alice', password='s3cr3t', uris=['https://github.com'])
vw.set_password(item, 'n3w-s3cr3t')        # the old password goes to the password history
vw.trash(item)
```

## Identify your script

Every login is tied to a *device* on the account, identified by the device identifier the client sends. A new
identifier creates a new device, and servers with mail configured send a "new device logged in" mail for it.
Pass a stable identifier so repeated runs count as one device:

```python
from vaultwarden2 import Device

vw = VaultwardenClient(url, device=Device(identifier='4b1e...-stable-uuid', name='backup-job'))
```

## Next steps

- [Authentication](authentication.md): API keys, two-step login, token refresh
- [Reading and searching](reading.md)
- [Changing the vault](writing.md) and its data-safety guarantees
- [Organizations](organizations.md), [Account](account.md), [Exports and backups](backups.md)
- [Errors, logging and async](errors-and-async.md)
