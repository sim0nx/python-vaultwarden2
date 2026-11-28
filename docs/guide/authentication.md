# Authentication

## Email and master password

```python
vw.login_password('me@example.org', master_password)
```

## Personal API key

The API key replaces email and password for *authentication*; decrypting the vault still needs the
master password.

```python
client_id, client_secret = vw.get_api_key(master_password)   # once, from a logged-in session
...
vw.login_api_key(client_id, client_secret, master_password)
```

`vw.rotate_api_key(master_password)` issues a new secret and invalidates the old one.

## Two-step login

Accounts with two-step login raise `TwoFactorRequiredError`; log in again with a code:

```python
from vaultwarden2 import TwoFactorRequiredError
from vaultwarden2.models import TwoFactorProvider

try:
  vw.login_password(email, password)
except TwoFactorRequiredError as e:
  print('available:', e.providers)
  vw.login_password(email, password, two_factor_token=input('code: '), two_factor_provider=TwoFactorProvider.AUTHENTICATOR)
```

Lost the authenticator? The recovery code logs you in and turns two-step login off (organizations that
require two-step login then revoke your membership until you set it up again):

```python
vw.login_with_recovery_code(email, password, recovery_code)
```

Setting up and removing an authenticator is described in [Account](account.md#two-step-login).

### Remembering a device

Pass `two_factor_remember=True` with the code. Afterwards `vw.two_factor_remember_token` holds a token that later
logins from the *same device* can use instead of a code. The server ties the token to the device identifier,
so use a stable [Device](getting-started.md#identify-your-script):

```python
vw.login_password(email, password, two_factor_token=code, two_factor_remember=True)
token = vw.two_factor_remember_token        # store it securely
...
vw.login_password(email, password, two_factor_token=token, two_factor_provider=TwoFactorProvider.REMEMBER)
```

Servers with `DISABLE_2FA_REMEMBER=true` issue no token.

## Sessions and tokens

Access tokens are refreshed automatically shortly before they expire, and once more if the server
unexpectedly rejects a token (HTTP 401). Concurrent requests share one refresh. Call `vw.refresh()` to
force one, `vw.logout()` to forget tokens and keys locally.

## Registration

Every account has an email address: it is the login name and the salt of the key derivation. Separately, a
vaultwarden server sends emails only when it has outgoing mail configured (`SMTP_HOST` or `USE_SENDMAIL`).

Registration works when the server allows the sign-up (`SIGNUPS_ALLOWED`, or the email's domain in
`SIGNUPS_DOMAINS_WHITELIST`, or an invitation on a server that sends no emails) and sends no verification email
(no outgoing mail configured, or `SIGNUPS_VERIFY=false`):

```python
from vaultwarden2.crypto import KdfParams

vw.register('new@example.org', master_password, name='New user', kdf=KdfParams.argon2id())
```

## Transport security

Use `https://`. Plain `http://` to anything but `localhost`, `127.0.0.1`, `::1` and `*.localhost` issues an
`InsecureTransportWarning`, because login hashes and tokens would travel unprotected.

The KDF settings the server announces are checked before any key is derived. The minimums are those of the
official apps (PBKDF2 5000 iterations; Argon2id 2 iterations, 16 MiB), so a malicious server cannot push
the login hash below what the official apps accept. The maximums (PBKDF2 2000000; Argon2id 10 iterations,
1024 MiB, 16 lanes) are this library's own protection against a server exhausting CPU or memory.
