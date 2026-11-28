# Server administration

`VaultwardenAdmin` (and `AsyncVaultwardenAdmin`) drive the vaultwarden admin panel with the server's admin
token (`ADMIN_TOKEN`). It is a separate client from `VaultwardenClient`: no vault keys are involved, and
admin power is never mixed into a user session.

```python
from vaultwarden2 import VaultwardenAdmin

with VaultwardenAdmin('https://vault.example.org', admin_token) as admin:
  for user in admin.users():
    print(user.email, user.enabled, user.last_active)
```

The client logs in on first use and again when the admin session expires (20 minutes by default).
Pass the plain token, also when the server stores it as an Argon2 hash. The token is never shown in
`repr()`.

## Users

Users can be given as object, id or email.

```python
admin.get_user('alice@example.org')
admin.invite_user('new@example.org')           # they finish the registration themselves
admin.resend_invite('new@example.org')         # server sends no emails: does nothing

admin.disable_user('alice@example.org')        # blocks logins, ends all sessions, keeps all data
admin.enable_user('alice@example.org')
admin.deauthorize_user('alice@example.org')    # logs out and removes every device
admin.remove_two_factor('alice@example.org')   # e.g. after a lost authenticator; 2FA-policy orgs then revoke the user
admin.delete_user('alice@example.org')         # permanent, with all personal data
```

## Organizations

The admin panel has no organization list in JSON, so `organizations()` collects them from the users'
memberships (each with its members and their roles).

```python
from vaultwarden2.models import OrganizationUserType

for org in admin.organizations():
  print(org.name, [u.email for u in org.owners])

admin.set_organization_role('bob@example.org', 'Acme', OrganizationUserType.ADMIN)   # never demotes the last owner
admin.delete_organization('Acme')                                                   # permanent, with all items
```

## Server

```python
admin.diagnostics_config()    # configuration as in the support report (secrets masked)
admin.backup_database()       # SQLite only; the backup file stays on the server
```

A second backup within the same second fails (the server names backup files by the second).

### Replacing the saved settings

!!! danger "Destructive"
    `set_config` replaces **all** settings saved through the admin panel. Every saved setting you do not
    include is removed, including secrets such as the SMTP password (the readable copy from
    `diagnostics_config()` masks them, so it cannot be sent back). Settings from environment variables are
    not affected; the server validates the result and rejects invalid configurations.

```python
admin.set_config({'signups_allowed': False, 'invitations_allowed': True, ...}, confirm='replace-all-settings')
```
