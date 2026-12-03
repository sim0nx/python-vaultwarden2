# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Registration and login."""

from __future__ import annotations

from vaultwarden2 import _core, _offload, crypto
from vaultwarden2._json import JsonObject
from vaultwarden2.crypto import KdfParams
from vaultwarden2.errors import ApiError, AuthenticationError, VaultwardenError
from vaultwarden2.models import TwoFactorProvider

from . import base as _base_mod
from .base import _body


class AsyncAuthMixin(_base_mod.AsyncClientBase):
  """Registration, the two login methods and the personal API key."""

  async def register(
    self,
    email: str,
    password: str,
    *,
    name: str | None = None,
    hint: str | None = None,
    kdf: KdfParams | None = None,
  ) -> None:
    """Create a new account.

    The user key and the RSA key pair are generated on this machine; the server only receives them encrypted
    with the master key, plus the authentication hash of the master password. The client is not logged in
    afterwards: call [login_password][vaultwarden2.AsyncVaultwardenClient.login_password].

    Works when the server allows the sign-up and does not send verification mails:

    * sign-up allowed: ``SIGNUPS_ALLOWED=true``, or the email's domain is in ``SIGNUPS_DOMAINS_WHITELIST`` (which
      then overrides ``SIGNUPS_ALLOWED``), or the email was invited on a server that sends no emails
      (neither ``SMTP_HOST`` nor ``USE_SENDMAIL`` configured);
    * no verification email: the server sends no emails, or ``SIGNUPS_VERIFY=false``.

    Args:
      email: Email address of the new account. Leading/trailing spaces are removed and it is lowercased,
        as in the official apps (it is also the KDF salt).
      password: The master password. It never leaves this machine.
      name: Display name of the account.
      hint: Master password hint, shown on request to whoever knows the email. Leave empty if unsure.
      kdf: Key derivation settings. Defaults to PBKDF2-SHA256 with 600000 iterations (the default of vaultwarden
        and the official apps); ``KdfParams.argon2id()`` uses Argon2id with the official apps' defaults.

    Raises:
      CryptoError: ``kdf`` is outside the supported range (see ``change_kdf``); nothing was sent.
      VaultwardenError: The server requires email verification; finish the registration from the mailed link.
      ApiError: The server refused the registration (sign-ups disabled, email already in use, invalid settings).
      RateLimitError: Too many requests.

    Example:
      ```python
      await vw.register('me@example.org', master_password, name='Me', kdf=KdfParams.argon2id())
      await vw.login_password('me@example.org', master_password)
      ```
    """
    response = await self._http.post(
      '/identity/accounts/register/send-verification-email',
      json={'email': crypto.normalize_email(email), 'name': name},
      headers=self._headers(Accept='application/json'),
    )
    body = _body(response)
    _core.raise_for_status(response.status_code, body)
    if not isinstance(body, str) or not body:
      raise VaultwardenError('the server requires email verification; finish the registration from the emailed link')
    payload = await _offload.arun_cpu(_core.register_payload, email, password, kdf or KdfParams.pbkdf2(), body, hint)
    response = await self._http.post('/identity/accounts/register/finish', json=payload, headers=self._headers())
    _core.raise_for_status(response.status_code, _body(response))

  async def login_password(
    self,
    email: str,
    password: str,
    *,
    two_factor_token: str | None = None,
    two_factor_provider: int | None = None,
    two_factor_remember: bool = False,
  ) -> None:
    """Log in with email and master password, and unlock the vault.

    The master key is derived locally from the password with the account's KDF settings; the server only
    receives an authentication hash, never the password. On success, decrypted items are available right away.

    Accounts with two-step login first raise [TwoFactorRequiredError][vaultwarden2.TwoFactorRequiredError];
    call again with ``two_factor_token`` (and ``two_factor_provider``).

    Args:
      email: The account's email address (case and surrounding spaces do not matter).
      password: The master password.
      two_factor_token: The code from the second factor, for example the 6 digits of an authenticator app.
      two_factor_provider: Which second factor ``two_factor_token`` comes from, see
        [TwoFactorProvider][vaultwarden2.models.TwoFactorProvider]. Defaults to the authenticator app.
      two_factor_remember: Ask the server for a "remember this device" token, available afterwards as
        [two_factor_remember_token][vaultwarden2.AsyncVaultwardenClient.two_factor_remember_token]; later logins from
        the same device can pass it instead of a code.

    Raises:
      TwoFactorRequiredError: The account needs a second factor; ``error.providers`` lists the offered methods.
      AuthenticationError: Wrong email, password or code, or the account is disabled.
      CryptoError: The server announced unsafe KDF settings, so no key was derived.
      RateLimitError: Too many login attempts; wait before retrying.

    Example:
      ```python
      try:
        await vw.login_password(email, password)
      except TwoFactorRequiredError:
        await vw.login_password(email, password, two_factor_token=input('code: '))
      ```
    """
    kdf = await self.prelogin(email)
    master_key = await _offload.arun_cpu(crypto.make_master_key, password, email, kdf)
    form = _core.token_form_password(
      email,
      crypto.master_password_hash(master_key, password),
      self.device,
      two_factor_token=two_factor_token,
      two_factor_provider=two_factor_provider,
      two_factor_remember=two_factor_remember,
    )
    self.logout()
    token = await self._token_request(form)
    await self._unlock(token, master_key)
    self._two_factor_remember_token = token.data.get_str('TwoFactorToken')

  async def login_api_key(self, client_id: str, client_secret: str, password: str) -> None:
    """Log in with the personal API key, and unlock the vault with the master password.

    The API key replaces email and password for authentication only (useful for automation and accounts with
    two-step login, which the API key bypasses). Decrypting the vault still needs the master password. The
    credentials are kept in memory so the session can be renewed without a refresh token.

    Args:
      client_id: The ``client_id`` of the personal API key (``user.<uuid>``), see
        [get_api_key][vaultwarden2.AsyncVaultwardenClient.get_api_key].
      client_secret: The ``client_secret`` of the personal API key.
      password: The master password, needed to unlock the vault.

    Raises:
      AuthenticationError: Wrong API key or master password.
      CryptoError: The server announced unsafe KDF settings, so no key was derived.
      RateLimitError: Too many login attempts.

    Example:
      ```python
      await vw.login_api_key(os.environ['BW_CLIENTID'], os.environ['BW_CLIENTSECRET'], master_password)
      ```
    """
    self.logout()
    token = await self._token_request(_core.token_form_api_key(client_id, client_secret, self.device))
    self._api_key = (client_id, client_secret)
    kdf_salt = _core.kdf_and_salt_from_token(token.data)
    if kdf_salt is None:
      email = (await self._load_profile()).get_str('email') or ''
      kdf_salt = (await self.prelogin(email), email)
    kdf, salt = kdf_salt
    await self._unlock(token, await _offload.arun_cpu(crypto.make_master_key, password, salt, kdf))

  async def _unlock(self, token: _core.TokenResponse, master_key: bytes) -> None:
    """Unwrap the user key and private key from a token response and load the organization keys.

    Args:
      token: The successful token response (carries the protected user key and private key).
      master_key: The master key derived from the master password.

    Raises:
      AuthenticationError: The keys cannot be unwrapped (wrong master password); the session is discarded.
    """
    try:
      self._keys = _core.unlock(master_key, token.data.get_str('Key'), token.data.get_str('PrivateKey'))
    except AuthenticationError:
      self.logout()
      raise
    _core.load_org_keys(await self._load_profile(), self._keys)

  async def login_with_recovery_code(self, email: str, password: str, recovery_code: str) -> None:
    """Log in with the two-step login recovery code, for example after losing the authenticator.

    The server then turns off all two-step login methods of the account and forgets all remembered devices; set
    two-step login up again afterwards. Organizations that require two-step login revoke the account's
    membership, as for any account without two-step login.

    Args:
      email: The account's email address.
      password: The master password.
      recovery_code: The recovery code shown when two-step login was set up
        (see [two_factor_recovery_code][vaultwarden2.AsyncVaultwardenClient.two_factor_recovery_code]).

    Raises:
      AuthenticationError: Wrong email, password or recovery code.
    """
    await self.login_password(email, password, two_factor_token=recovery_code, two_factor_provider=TwoFactorProvider.RECOVERY_CODE)

  async def get_api_key(self, password: str) -> tuple[str, str]:
    """Read the personal API key of the logged-in account.

    The secret does not change by reading it; use
    [rotate_api_key][vaultwarden2.AsyncVaultwardenClient.rotate_api_key] to replace it.

    Args:
      password: The master password (the server re-checks it before revealing the key).

    Returns:
      ``(client_id, client_secret)`` for [login_api_key][vaultwarden2.AsyncVaultwardenClient.login_api_key].

    Raises:
      ApiError: Wrong master password, or the server returned no key.
    """
    profile = self._profile or await self._load_profile()
    body = JsonObject(await self.request('POST', '/api/accounts/api-key', json={'masterPasswordHash': await self._password_hash(password)}))
    secret = body.get_str('apiKey')
    if not secret:
      raise ApiError(500, 'server returned no apiKey')
    return f'user.{profile.get_str("id")}', secret
