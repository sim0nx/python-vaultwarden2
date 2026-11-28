# Changing the vault

## Everyday helpers

They take an item or its id, and a folder as object, id or name:

```python
item = vw.create_login('GitHub', username='alice', password='s3cr3t',
                       uris=['https://github.com'], totp='otpauth://totp/...',
                       folder='Work', fields={'recovery': 'abcd'})   # fields become hidden custom fields
vw.create_note('Wifi', 'SSID: home')
vw.create_card('Visa', cardholder_name='Alice', number='4111...', exp_month='12', exp_year='2030', code='123')
vw.create_identity('Me', first_name='Alice', email='alice@example.org')
vw.create_ssh_key('Deploy key', private_key=pem)   # public key and fingerprint are derived

vw.set_password(item, 'n3w')      # old password -> password history (5 entries kept)
vw.rename(item, 'GitHub (work)')
vw.move(item, 'Personal')         # or None for "no folder"
vw.set_favorite(item)
vw.archive(item); vw.unarchive(item)
vw.trash(item); vw.restore(item)
vw.delete(item)                   # permanent, cannot be undone
```

New items get their own random item key, as items created by the official apps do.

## Full control with models

```python
from dataclasses import replace
from vaultwarden2.models import Cipher, CipherType, Login, LoginUri, UriMatch

item = vw.create_cipher(Cipher(type=CipherType.LOGIN, name='GitHub',
                               login=Login(username='alice', uris=(LoginUri(uri='https://github.com', match=UriMatch.HOST),))))
item = vw.update_cipher(replace(item, notes='changed'))
```

Always start an update from an item you read (`get_cipher`, `sync`, a create result) and change it with
`dataclasses.replace`.

## Folders and attachments

```python
f = vw.create_folder('Work'); vw.rename_folder(f, 'Job'); vw.delete_folder(f)   # items move to "no folder"

item = vw.add_attachment(item, 'id.pdf', pdf_bytes)
data = vw.download_attachment(item, item.attachments[0])
vw.delete_attachment(item, item.attachments[0])
```

### Nested folders

The server stores folders flat: each folder is an id and an encrypted name, nothing more. The web vault and the
mobile apps show a folder tree by splitting names at `/`, so a folder named `Work/Clients` appears as `Clients`
inside `Work`. Nesting is therefore just a naming convention:

```python
vw.create_folder('Work')
vw.create_folder('Work/Clients')          # shown inside "Work"
vw.create_login('ACME portal', folder='Work/Clients')
```

- Folders refer to each other by name only. Renaming or deleting `Work` leaves `Work/Clients` unchanged: rename
  each sub-folder yourself if the tree should follow.
- A folder whose parent does not exist (`Orphan/Sub` without `Orphan`) is shown at the top level under its full name.
- Leading and trailing `/` are ignored when the tree is drawn.
- Folder references (`folder='Work/Clients'`) always use the full name.

Collection names follow the same convention (see [Organizations](organizations.md)).

## Several items at once

```python
vw.move_many(items, 'Archive folder')
vw.trash_many(items); vw.restore_many(items)
vw.archive_many(items); vw.unarchive_many(items)
```

The server applies bulk changes one by one and stops at the first error, so the library first checks
every item (exists, accessible, in the right state). If anything is wrong, nothing is sent and
`UnsafeWriteError` lists the problems. Permanent deletion is only available one item at a time.

## Data safety

The library is built never to lose or corrupt data on the server:

**One item, only your changes.** Updating an item uploads that item only (the API stores an item's content
as one unit). The upload is built from the item's *current* server version: fields you did not change keep
their exact ciphertext, only your changes are re-encrypted.

**Conflicts.** If someone changed one of *your* fields on the server since you read the item,
`update_cipher` raises `ConflictError` and sends nothing; re-read and retry. Changes to other fields are
kept. With `update_cipher(item, strict=True)` any server-side change since you read the item is a conflict.

**Verification.** Before upload every payload is decrypted again and compared with the intended result:
item updates, new items, items moved into an organization, re-wrapped keys after password/KDF/email
changes, names, attachments.

**Never touch what is not understood.** Parts of an item the library cannot interpret (`item.issues`)
are kept byte for byte; changing them is refused. Moving an item into an organization is refused if it
holds encrypted data that cannot be re-encrypted.

**Refuse instead of guessing.** If the server leaves out data that an update would have to send back
(group access, member permissions, a billing email), the update is refused instead of sending empty values.

Every refusal raises `UnsafeWriteError` (or `ConflictError`) *before* anything is sent.

A note on timing: the server only rejects an update whose base is more than one second older than the item
on the server, so two writers changing the same item within about a second can still race. This is a server
limitation; within it, the merge protects every field you did not change.
