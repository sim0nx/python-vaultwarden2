# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Account management.

Every operation is a single server-side request. Password, KDF and email changes only re-wrap the user key
with a new master key; vault data is never re-encrypted, so nothing can become unreadable.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from urllib.parse import quote

from vaultwarden2 import _core, _offload, crypto
from vaultwarden2._json import JsonObject
from vaultwarden2.errors import ApiError, VaultwardenError
from vaultwarden2.models import KnownDevice, TotpSetup, TwoFactorProvider
from vaultwarden2.totp import totp_code

from . import auth as _auth_mod

if TYPE_CHECKING:
  from vaultwarden2.crypto import KdfParams


class AsyncAccountMixin(_auth_mod.AsyncAuthMixin):
  """Master password, KDF, email, two-step login, devices and the account itself."""

  async def _email(self) -> str:
    """The email of the logged-in account.

    Returns:
      The email address (from the cached profile, fetched if needed).
    """
    profile = self._profile or await self._load_profile()
    return profile.get_str('email') or ''

  async def _after_credentials_change(self, email: str, password: str) -> None:
    """Get a fresh session after the server reset the security stamp.

    Tries the refresh token first and falls back to a full login with the new credentials.

    Args:
      email: The (possibly new) email address.
      password: The (possibly new) master password.
    """
    try:
      await self.refresh()
    except VaultwardenError:
      await self.login_password(email, password)
    else:
      await self._load_profile()

  async def verify_password(self, password: str) -> bool:
    """Check the master password against the server, without logging in again.

    Args:
      password: The master password to check.

    Returns:
      True if the password is correct.

    Raises:
      ApiError: The server failed for another reason than a wrong password.
    """
    try:
      await self.request('POST', '/api/accounts/verify-password', json={'masterPasswordHash': await self._password_hash(password)})
    except ApiError as e:
      if e.status_code == 400:
        return False
      raise
    return True

  async def change_master_password(self, old_password: str, new_password: str, *, hint: str | None = None) -> None:
    """Change the master password.

    The user key is re-wrapped with the new master key in one atomic request; vault data is not touched. The
    payload is re-derived and checked before it is sent. The server logs out all other devices; this client
    continues with a fresh session.

    Args:
      old_password: The current master password.
      new_password: The new master password.
      hint: The new password hint; None removes the hint.

    Raises:
      ApiError: The current password is wrong; nothing was changed.
      UnsafeWriteError: The self-check of the new key material failed; nothing was sent.
    """
    keys = self._require_keys()
    email = await self._email()
    kdf = await self.prelogin(email)
    payload = {
      'masterPasswordHash': await self._password_hash(old_password),
      'masterPasswordHint': hint,
      **await _offload.arun_cpu(_core.master_password_data, email, new_password, kdf, keys.user_key),
    }
    await self.request('POST', '/api/accounts/password', json=payload)
    await self._after_credentials_change(email, new_password)

  async def set_password_hint(self, password: str, hint: str | None) -> None:
    """Set or remove the master password hint.

    Internally a password change to the same password, so other devices are logged out.

    Args:
      password: The current master password.
      hint: The new hint; None removes it.

    Raises:
      ApiError: The password is wrong; nothing was changed.
    """
    await self.change_master_password(password, password, hint=hint)

  async def change_kdf(self, password: str, kdf: KdfParams) -> None:
    """Change the key derivation settings, for example from PBKDF2 to Argon2id.

    Atomic like [change_master_password][vaultwarden2.AsyncVaultwardenClient.change_master_password]: only the
    user key is re-wrapped. The settings are checked against vaultwarden's limits before anything is sent.

    Args:
      password: The master password.
      kdf: The new settings, for example ``KdfParams.argon2id()`` or ``KdfParams.pbkdf2(1_000_000)``.

    Raises:
      CryptoError: The settings are outside the supported range: PBKDF2 100000-2000000 iterations; Argon2id
        2-10 iterations, 16-1024 MiB, 1-16 lanes. Within it, vaultwarden accepts the settings and both this library
        and the official apps can log in afterwards. Nothing was sent.
      ApiError: The password is wrong; nothing was changed.
    """
    _core.validate_kdf(kdf)
    keys = self._require_keys()
    email = await self._email()
    payload = {
      'masterPasswordHash': await self._password_hash(password),
      **await _offload.arun_cpu(_core.master_password_data, email, password, kdf, keys.user_key),
    }
    await self.request('POST', '/api/accounts/kdf', json=payload)
    await self._after_credentials_change(email, password)

  async def request_email_change(self, new_email: str, password: str) -> None:
    """Start an email change: the server mails a confirmation token to the new address.

    Servers that send no emails (neither ``SMTP_HOST`` nor ``USE_SENDMAIL`` configured) skip the token check, see
    [confirm_email_change][vaultwarden2.AsyncVaultwardenClient.confirm_email_change].

    Args:
      new_email: The new email address.
      password: The master password.

    Raises:
      ApiError: Wrong password, the address is in use, or email changes are disabled on the server.
    """
    payload = {'newEmail': crypto.normalize_email(new_email), 'masterPasswordHash': await self._password_hash(password)}
    await self.request('POST', '/api/accounts/email-token', json=payload)

  async def confirm_email_change(self, new_email: str, password: str, token: str | None = None) -> None:
    """Finish an email change.

    The email is the KDF salt, so the user key is re-wrapped for the new address (atomic, vault data untouched).
    This client continues with a fresh session.

    Args:
      new_email: The new email address (as passed to ``request_email_change``).
      password: The master password.
      token: The token from the confirmation mail. Servers that send no emails do not check it, so it can be omitted.

    Raises:
      ApiError: Wrong password or token, or no email change is pending.
    """
    keys = self._require_keys()
    old_email = await self._email()
    kdf = await self.prelogin(old_email)
    data = await _offload.arun_cpu(_core.master_password_data, new_email, password, kdf, keys.user_key)
    payload = {
      'masterPasswordHash': await self._password_hash(password),
      'newEmail': crypto.normalize_email(new_email),
      'newMasterPasswordHash': data['authenticationData']['masterPasswordAuthenticationHash'],
      'key': data['unlockData']['masterKeyWrappedUserKey'],
      'token': token or '0',
    }
    await self.request('POST', '/api/accounts/email', json=payload)
    await self._after_credentials_change(new_email, password)

  async def update_profile(self, *, name: str) -> None:
    """Change the account's display name.

    Args:
      name: The new name (at most 50 characters).

    Raises:
      ApiError: The server rejected the name.
    """
    await self.request('PUT', '/api/accounts/profile', json={'name': name})
    await self._load_profile()

  async def rotate_api_key(self, password: str) -> tuple[str, str]:
    """Replace the personal API key secret; the old secret stops working immediately.

    Args:
      password: The master password.

    Returns:
      ``(client_id, client_secret)``: the id is unchanged, the secret is new.

    Raises:
      ApiError: Wrong password, or the server returned no key.
    """
    body = JsonObject(await self.request('POST', '/api/accounts/rotate-api-key', json={'masterPasswordHash': await self._password_hash(password)}))
    secret = body.get_str('apiKey')
    if not secret:
      raise ApiError(500, 'server returned no apiKey')
    if self._api_key is not None:
      self._api_key = (self._api_key[0], secret)
    profile = self._profile or await self._load_profile()
    return f'user.{profile.get_str("id")}', secret

  async def delete_account(self, password: str, *, confirm: str) -> None:
    """Delete the account with all personal items, folders and sends. This cannot be undone.

    The client is logged out afterwards.

    Args:
      password: The master password.
      confirm: The account's email address, repeated as a guard against accidental calls
        (case and spaces do not matter).

    Raises:
      VaultwardenError: ``confirm`` does not match the account's email; nothing was sent.
      ApiError: Wrong password.
    """
    email = await self._email()
    if crypto.normalize_email(confirm) != crypto.normalize_email(email):
      raise VaultwardenError('confirm must be the email address of the account being deleted')
    await self.request('DELETE', '/api/accounts', json={'masterPasswordHash': await self._password_hash(password)})
    self.logout()

  # ------------------------------------------------------------ two-step login

  async def two_factor_providers(self) -> list[TwoFactorProvider | int]:
    """The enabled two-step login methods.

    Returns:
      The enabled providers, see [TwoFactorProvider][vaultwarden2.models.TwoFactorProvider]
      (unknown provider numbers are returned as plain ints). Empty if two-step login is off.
    """
    body = JsonObject(await self.request('GET', '/api/two-factor'))
    result: list[TwoFactorProvider | int] = []
    for entry in body.objs('data'):
      value = entry.get_int('type')
      if value is not None and entry.get_bool('enabled', default=True):
        try:
          result.append(TwoFactorProvider(value))
        except ValueError:
          result.append(value)
    return result

  async def begin_totp_setup(self, password: str) -> TotpSetup:
    """Start setting up an authenticator app (TOTP).

    Nothing changes on the account yet. Show ``setup.uri`` as a QR code or ``setup.secret`` for manual entry,
    then call [finish_totp_setup][vaultwarden2.AsyncVaultwardenClient.finish_totp_setup] with a code from the app.

    Args:
      password: The master password.

    Returns:
      The pending setup with the secret and the ``otpauth://`` URI.

    Raises:
      VaultwardenError: An authenticator is already enabled; disable it first.
      ApiError: Wrong password.
    """
    body = JsonObject(await self.request('POST', '/api/two-factor/get-authenticator', json={'masterPasswordHash': await self._password_hash(password)}))
    authenticator = body.obj('authenticator')
    secret = authenticator.get_str('key') if authenticator else None
    if authenticator is None or not secret:
      raise ApiError(500, 'server returned no authenticator key')
    if authenticator.get_bool('enabled'):
      raise VaultwardenError('an authenticator is already enabled; disable it first')
    email = await self._email()
    uri = f'otpauth://totp/{quote("Vaultwarden:" + email)}?secret={secret}&issuer=Vaultwarden'
    return TotpSetup(secret=secret, uri=uri, verification_token=body.get_str('userVerificationToken') or '')

  async def finish_totp_setup(self, setup: TotpSetup, password: str, code: str | None = None) -> str:
    """Enable the authenticator after checking a current code from it.

    The server accepts each 30-second code only once, so the next login needs a newer code.

    Args:
      setup: The pending setup from ``begin_totp_setup``.
      password: The master password (needed to read the recovery code).
      code: The current code shown by the authenticator app. Without it, the library computes the code from
        the secret, for automation that stores the secret itself.

    Returns:
      The recovery code. Store it safely: it is the way back in if the authenticator is lost.

    Raises:
      ApiError: The code is wrong or expired.
    """
    payload = {'key': setup.secret, 'token': code or totp_code(setup.secret).code, 'userVerificationToken': setup.verification_token}
    await self.request('POST', '/api/two-factor/authenticator', json=payload)
    recovery = await self.two_factor_recovery_code(password)
    if not recovery:
      raise ApiError(500, 'authenticator enabled but the server returned no recovery code')
    return recovery

  async def disable_totp(self, password: str) -> None:
    """Turn the authenticator off. Does nothing if none is enabled.

    Args:
      password: The master password.

    Raises:
      ApiError: Wrong password.
    """
    body = JsonObject(await self.request('POST', '/api/two-factor/get-authenticator', json={'masterPasswordHash': await self._password_hash(password)}))
    authenticator = body.obj('authenticator')
    if authenticator is None or not authenticator.get_bool('enabled'):
      return
    payload = {'key': authenticator.get_str('key'), 'userVerificationToken': body.get_str('userVerificationToken')}
    await self.request('DELETE', '/api/two-factor/authenticator', json=payload)

  async def two_factor_recovery_code(self, password: str) -> str | None:
    """Read the two-step login recovery code.

    Args:
      password: The master password.

    Returns:
      The recovery code, or None if no two-step method is enabled.

    Raises:
      ApiError: Wrong password.
    """
    body = JsonObject(await self.request('POST', '/api/two-factor/get-recover', json={'masterPasswordHash': await self._password_hash(password)}))
    return body.get_str('code')

  # ------------------------------------------------------------ devices and sessions

  async def devices(self) -> list[KnownDevice]:
    """The devices (clients) that have logged in to the account.

    Returns:
      One entry per device, including this client.
    """
    body = JsonObject(await self.request('GET', '/api/devices'))
    return [
      KnownDevice(
        id=d.get_str('id') or '',
        name=d.get_str('name'),
        type=d.get_int('type'),
        identifier=d.get_str('identifier'),
        creation_date=d.get_datetime('creationDate'),
        raw=d.raw,
      )
      for d in body.objs('data')
    ]

  async def deauthorize_sessions(self, password: str, *, relogin: bool = True) -> None:
    """Log out every device, including this one.

    The server issues a new security stamp, so all existing sessions end, and removes all devices from the
    account's device list.

    Args:
      password: The master password.
      relogin: Log this client in again afterwards. Accounts with two-step login cannot do that without a code:
        pass False and log in yourself.

    Raises:
      ApiError: Wrong password; nothing was changed.
      TwoFactorRequiredError: ``relogin`` is True but the account needs a second factor.
    """
    email = await self._email()
    await self.request('POST', '/api/accounts/security-stamp', json={'masterPasswordHash': await self._password_hash(password)})
    if relogin:
      await self.login_password(email, password)
    else:
      self.logout()
