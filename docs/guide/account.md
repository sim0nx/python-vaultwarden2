# Account

All account changes are single server-side operations. Password, KDF and email changes only re-wrap your
user key with a new master key; vault data is never re-encrypted, so nothing can become unreadable. The server
logs out other sessions (an email change logs out all of them); this client continues with a fresh session.

## Password, KDF, email

```python
from vaultwarden2.crypto import KdfParams

vw.verify_password(master_password)                         # True / False
vw.change_master_password(old, new, hint='...')
vw.set_password_hint(master_password, 'think horses')
vw.change_kdf(master_password, KdfParams.argon2id())        # defaults: 6 iterations, 32 MiB, 4 lanes

vw.request_email_change('new@example.org', master_password) # servers with mail send a token
vw.confirm_email_change('new@example.org', master_password, token)
```

## Two-step login

```python
setup = vw.begin_totp_setup(master_password)
print(setup.uri)                                            # show as QR code / add to an authenticator app
recovery_code = vw.finish_totp_setup(setup, master_password, code_from_app)
vw.two_factor_providers()
vw.disable_totp(master_password)
vw.two_factor_recovery_code(master_password)
```

`change_kdf` only accepts settings that vaultwarden accepts and that this library and the official apps can
log in with afterwards: PBKDF2 100000-2000000 iterations; Argon2id 2-10 iterations, 16-1024 MiB, 1-16 lanes.

Store the recovery code safely. The server accepts each 30-second code only once.

## Devices, profile, deletion

```python
vw.devices()
vw.deauthorize_sessions(master_password)                    # logs out and removes every device; this client logs in again
vw.update_profile(name='Alice')
vw.delete_account(master_password, confirm='me@example.org')   # permanent; repeat the email to confirm
```
