# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Client core shared by every part of the client: HTTP transport, sessions and tokens, unlocked keys.

``vaultwarden2._async`` holds the source; ``vaultwarden2._sync`` is generated from it by unasyncd.
"""

from __future__ import annotations

import time
import warnings
from typing import TYPE_CHECKING, Any, Self
from urllib.parse import quote

import httpx2

from vaultwarden2 import _core, _offload, crypto
from vaultwarden2._core import Device, UserKeys
from vaultwarden2._json import JsonObject
from vaultwarden2.errors import ApiError, AuthenticationError, InsecureTransportWarning, NotUnlockedError, VaultwardenError
from vaultwarden2.models import (
  Cipher,
  CollectionAccess,
)

if TYPE_CHECKING:
  from types import TracebackType

  from vaultwarden2.crypto import KdfParams, SymmetricKey
  from vaultwarden2.models import CollectionRef, ItemRef


DEFAULT_TIMEOUT = 30.0


def _body(response: httpx2.Response) -> Any:
  """Decode a response body.

  Args:
    response: The HTTP response.

  Returns:
    The decoded JSON value, the text for non-JSON bodies, or None for an empty body.
  """
  if not response.content:
    return None
  try:
    return response.json()
  except ValueError:
    return response.text


def _api_body(response: httpx2.Response) -> Any:
  """Decode the body of a successful API response, which must be JSON (or empty).

  A non-JSON answer (for example the HTML login page of a proxy in front of the server) is an error: read as
  JSON it would look like an empty result.

  Args:
    response: The HTTP response.

  Returns:
    The decoded JSON value, or None for an empty body.

  Raises:
    ApiError: The body is not JSON.
  """
  if not response.content:
    return None
  try:
    return response.json()
  except ValueError:
    raise ApiError(response.status_code, 'the server answered with non-JSON content (a proxy or login page in front of vaultwarden?)') from None


class AsyncClientBase:
  """HTTP plumbing, session handling and unlocked key state shared by all parts of the client.

  Not used directly: [AsyncVaultwardenClient][vaultwarden2.AsyncVaultwardenClient] combines it with the feature
  mixins.

  Args:
    base_url: Address of the server, for example ``https://vault.example.org``. A trailing slash is ignored.
      Plain ``http://`` to anything but localhost triggers an
      [InsecureTransportWarning][vaultwarden2.InsecureTransportWarning].
    timeout: Timeout for every HTTP request, in seconds.
    verify: Verify the server's TLS certificate (passed to httpx2). Only disable for local testing.
    device: How this client appears in the account's device list. Pass the same
      [Device][vaultwarden2.Device] (same ``identifier``) on every run so repeated runs count as one device
      and do not trigger "new device" notifications. Defaults to a new random device.
    http_client: A preconfigured httpx2 client, for example with a proxy or a custom transport. Its
      ``base_url`` must point at the server. It is closed together with this client. Defaults to a new client
      built from ``base_url``, ``timeout`` and ``verify``.
  """

  def __init__(
    self,
    base_url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    verify: bool = True,
    device: Device | None = None,
    http_client: httpx2.AsyncClient | None = None,
  ) -> None:
    self.base_url = base_url.rstrip('/')
    _warn_if_plaintext(self.base_url)
    self.device = device or Device()
    self._http = http_client or httpx2.AsyncClient(base_url=self.base_url, timeout=timeout, verify=verify)
    self._access_token: str | None = None
    self._refresh_token: str | None = None
    self._expires_at = 0.0
    self._api_key: tuple[str, str] | None = None
    self._keys: UserKeys | None = None
    self._profile: JsonObject | None = None
    self._two_factor_remember_token: str | None = None
    self._refresh_lock = _offload.new_async_lock()

  async def close(self) -> None:
    """Close the connection pool. The client cannot be used afterwards."""
    await self._http.aclose()

  async def __aenter__(self) -> Self:
    """Use the client as a context manager that closes it on exit.

    Returns:
      The client itself.
    """
    return self

  async def __aexit__(
    self,
    exc_type: type[BaseException] | None,
    exc: BaseException | None,
    tb: TracebackType | None,
  ) -> None:
    """Close the client when leaving the ``with`` block.

    Args:
      exc_type: Type of the exception that ended the block, if any.
      exc: The exception that ended the block, if any.
      tb: Its traceback, if any.
    """
    await self.close()

  @property
  def is_authenticated(self) -> bool:
    """Whether the client has logged in (the access token may still need a refresh).

    Returns:
      True after a successful login, False before and after [logout][vaultwarden2.AsyncVaultwardenClient.logout].
    """
    return self._access_token is not None

  @property
  def is_unlocked(self) -> bool:
    """Whether the vault keys are available, so items can be decrypted and encrypted.

    Returns:
      True after a successful login, False before and after logout.
    """
    return self._keys is not None

  def logout(self) -> None:
    """Forget tokens and keys locally.

    Nothing is sent to the server; the device stays registered on the account. Log in again to continue.
    """
    self._access_token = self._refresh_token = None
    self._expires_at = 0.0
    self._api_key = None
    self._keys = None
    self._profile = None
    self._two_factor_remember_token = None

  @property
  def two_factor_remember_token(self) -> str | None:
    """The "remember this device" token from the last two-step login with ``two_factor_remember=True``.

    Store it securely and pass it on later logins as ``two_factor_token`` with
    ``two_factor_provider=TwoFactorProvider.REMEMBER`` to skip the second factor. The server only accepts it
    from the same device: use the same [Device][vaultwarden2.Device] identifier. It is reset by ``logout()``,
    replaced by every new remembered login, and not issued when the server disables the feature
    (``DISABLE_2FA_REMEMBER``) or the login used no second factor.

    Returns:
      The token, or None.
    """
    return self._two_factor_remember_token

  def _require_keys(self) -> UserKeys:
    """Return the unlocked keys or fail.

    Returns:
      The session's key material.

    Raises:
      NotUnlockedError: Nobody is logged in.
    """
    if self._keys is None:
      raise NotUnlockedError('log in first')
    return self._keys

  def _headers(self, **extra: str) -> dict[str, str]:
    """Headers sent with every request.

    Args:
      **extra: Additional headers for this request.

    Returns:
      The client version and device type headers, plus ``extra``.
    """
    return {'Bitwarden-Client-Version': _core.CLIENT_VERSION, 'Device-Type': str(self.device.type), **extra}

  async def _token_request(self, form: dict[str, str]) -> _core.TokenResponse:
    """Call the token endpoint and store the new tokens.

    Args:
      form: The form fields for the grant (password, API key or refresh token).

    Returns:
      The parsed token response.
    """
    response = await self._http.post('/identity/connect/token', data=form, headers=self._headers(Accept='application/json'))
    token = _core.parse_token_response(response.status_code, _body(response))
    self._access_token = token.access_token
    self._refresh_token = token.refresh_token or self._refresh_token
    self._expires_at = time.monotonic() + token.expires_in
    return token

  def _token_expiring(self) -> bool:
    """Whether the access token expires within the refresh margin.

    Returns:
      True if a refresh is due.
    """
    return time.monotonic() >= self._expires_at - _core.TOKEN_REFRESH_MARGIN

  async def _ensure_token(self) -> str:
    """Return a valid access token, refreshing it first if it is about to expire.

    Concurrent callers share one refresh.

    Returns:
      The access token.

    Raises:
      NotUnlockedError: Nobody is logged in.
    """
    if self._access_token is None:
      raise NotUnlockedError('log in first')
    if self._token_expiring():
      async with self._refresh_lock:
        # Concurrent callers wait here; only the first one refreshes, the others reuse its token.
        if self._token_expiring():
          await self._refresh_unlocked()
    if self._access_token is None:  # pragma: no cover - refresh raises instead
      raise NotUnlockedError('log in first')
    return self._access_token

  async def request(self, method: str, path: str, *, json: Any = None, params: dict[str, Any] | None = None, files: Any = None) -> Any:
    """Send an authenticated request to any API endpoint and return the decoded response.

    An escape hatch for endpoints this library does not wrap yet. The access token is refreshed when needed;
    if the server rejects it (HTTP 401), it is refreshed once and the request is sent again, unless ``files``
    holds streams that cannot be read twice.

    Args:
      method: HTTP method, for example ``'GET'`` or ``'PUT'``.
      path: Path below the server address, for example ``'/api/folders'``.
      json: Request body, sent as JSON.
      params: Query parameters.
      files: Multipart files, in the format httpx2 accepts.

    Returns:
      The decoded JSON body, or None for an empty response.

    Raises:
      VaultwardenError: ``path`` contains a ``.`` or ``..`` segment; nothing was sent.
      NotUnlockedError: Nobody is logged in.
      AuthenticationError: The session was rejected and could not be renewed.
      RateLimitError: The server answered HTTP 429.
      ApiError: Any other non-2xx answer, or a successful answer that is not JSON.
    """
    _check_path(path)
    token = await self._ensure_token()
    response = await self._http.request(method, path, json=json, params=params, files=files, headers=self._headers(Authorization=f'Bearer {token}'))
    if response.status_code == httpx2.codes.UNAUTHORIZED and (self._refresh_token or self._api_key) and _replayable(files):
      async with self._refresh_lock:
        if self._access_token == token:  # nobody else refreshed in the meantime
          await self._refresh_unlocked()
      token = self._access_token or token
      response = await self._http.request(method, path, json=json, params=params, files=files, headers=self._headers(Authorization=f'Bearer {token}'))
    _core.raise_for_status(response.status_code, _body(response))
    return _api_body(response)

  async def alive(self) -> bool:
    """Check whether the server is up (``/alive``). Needs no login.

    Returns:
      True if the server answered the health check.
    """
    response = await self._http.get('/alive')
    return response.status_code == httpx2.codes.OK

  async def server_version(self) -> str | None:
    """The vaultwarden version of the server. Needs no login.

    Returns:
      The version string, for example ``'1.37.5'``, or None if the server did not report one.
    """
    response = await self._http.get('/api/version')
    body = _body(response)
    return body if response.status_code == httpx2.codes.OK and isinstance(body, str) else None

  async def prelogin(self, email: str) -> KdfParams:
    """Look up the key derivation settings of an account. Needs no login.

    For unknown emails the server answers with plausible decoy settings, so this cannot be used to find out
    whether an account exists.

    Args:
      email: The account's email address.

    Returns:
      The KDF settings the account uses.

    Raises:
      CryptoError: The server announced settings outside the safe bounds of the official apps.
      ApiError: The server rejected the request.
    """
    response = await self._http.post('/identity/accounts/prelogin', json={'email': crypto.normalize_email(email)}, headers=self._headers())
    body = _body(response)
    _core.raise_for_status(response.status_code, body)
    return _core.parse_kdf(JsonObject(body))

  async def _load_profile(self) -> JsonObject:
    """Fetch the account profile and cache it.

    Returns:
      The profile JSON.
    """
    self._profile = JsonObject(await self.request('GET', '/api/accounts/profile'))
    return self._profile

  async def refresh(self) -> None:
    """Renew the access token now.

    Uses the refresh token, or the stored API key credentials after an API key login. Requests refresh
    automatically shortly before expiry, so calling this is rarely needed.

    Raises:
      AuthenticationError: The session cannot be renewed; log in again.
    """
    async with self._refresh_lock:
      await self._refresh_unlocked()

  async def _refresh_unlocked(self) -> None:
    """Renew the access token; the caller holds the refresh lock.

    Raises:
      AuthenticationError: Neither the refresh token nor stored API key credentials work.
    """
    if self._refresh_token:
      try:
        await self._token_request(_core.token_form_refresh(self._refresh_token))
      except AuthenticationError:
        if self._api_key is None:
          raise
      else:
        return
    if self._api_key is None:
      raise AuthenticationError('session expired and cannot be refreshed; log in again')
    await self._token_request(_core.token_form_api_key(*self._api_key, self.device))

  async def _password_hash(self, password: str) -> str:
    """Compute the server authentication hash of the master password, for endpoints that re-verify it.

    Args:
      password: The master password.

    Returns:
      The base64 authentication hash.
    """
    profile = self._profile or await self._load_profile()
    email = profile.get_str('email') or ''
    master_key = await _offload.arun_cpu(crypto.make_master_key, password, email, await self.prelogin(email))
    return crypto.master_password_hash(master_key, password)

  def _user_id(self) -> str:
    """The id of the logged-in user.

    Returns:
      The user id.

    Raises:
      NotUnlockedError: Nobody is logged in.
    """
    user_id = self._profile.get_str('id') if self._profile else None
    if not user_id:
      raise NotUnlockedError('log in first')
    return user_id

  def _org_key(self, org_id: str) -> SymmetricKey:
    """The key of an organization the user is a confirmed member of.

    Args:
      org_id: The organization id.

    Returns:
      The organization key.

    Raises:
      NotUnlockedError: The key is not available (not logged in, or the membership is not confirmed yet).
    """
    keys = self._require_keys()
    if org_id not in keys.org_keys:
      raise NotUnlockedError(f'no key for organization {org_id} (membership not confirmed yet?)')
    return keys.org_keys[org_id]


def _warn_if_plaintext(base_url: str) -> None:
  """Warn when credentials would travel over plain HTTP to a non-local server.

  Args:
    base_url: The server address.
  """
  url = httpx2.URL(base_url)
  if url.scheme == 'http' and url.host not in {'localhost', '127.0.0.1', '::1'} and not url.host.endswith('.localhost'):
    warnings.warn(f'{base_url} uses plain HTTP; use HTTPS for anything but local testing', InsecureTransportWarning, stacklevel=3)


def _seg(value: object) -> str:
  """Escape one URL path segment (an id or email), so it cannot change which endpoint a request goes to.

  Args:
    value: The id or other value.

  Returns:
    The percent-encoded segment (``/``, ``?``, ``#`` and ``%`` included).

  Raises:
    VaultwardenError: The value is empty, ``.`` or ``..``.
  """
  text = str(value)
  if text in {'', '.', '..'}:
    raise VaultwardenError(f'invalid id {text!r} for a request path')
  return quote(text, safe='@')


def _check_path(path: str) -> None:
  """Refuse request paths with ``.`` or ``..`` segments: the HTTP client resolves them to another endpoint.

  Args:
    path: The request path.

  Raises:
    VaultwardenError: The path has a dot segment.
  """
  if any(part in {'.', '..'} for part in path.split('?', 1)[0].split('/')):
    raise VaultwardenError(f'request path {path!r} contains a "." or ".." segment')


def _replayable(files: Any) -> bool:
  """Whether a multipart ``files`` argument can be sent twice.

  httpx accepts a dict or a list of ``(field, value)`` pairs; ``value`` is the content or a
  ``(filename, content[, content_type[, headers]])`` tuple. File objects are consumed by the first send.

  Args:
    files: The ``files`` argument of a request, or None.

  Returns:
    True if every content is in-memory ``bytes`` or ``str`` (or there are no files).
  """
  if files is None:
    return True
  pairs = files.items() if isinstance(files, dict) else files
  for _field, value in pairs:
    content = value[1] if isinstance(value, tuple) else value
    if not isinstance(content, bytes | str):
      return False
  return True


def _item_id(item: ItemRef) -> str:
  """The id of an item given as object or id.

  Args:
    item: An item or its id.

  Returns:
    The item id.
  """
  return item.id if isinstance(item, Cipher) else item


def _collection_id(collection: CollectionRef) -> str:
  """The id of a collection given as object, access entry or id.

  Args:
    collection: A collection, a collection access entry or a collection id.

  Returns:
    The collection id.
  """
  return collection if isinstance(collection, str) else collection.id


def _collection_access(collection: CollectionRef) -> CollectionAccess:
  """A collection access entry with default rights for a collection reference.

  Args:
    collection: A collection, an access entry (returned unchanged) or a collection id.

  Returns:
    The access entry.
  """
  if isinstance(collection, CollectionAccess):
    return collection
  return CollectionAccess(id=_collection_id(collection))
