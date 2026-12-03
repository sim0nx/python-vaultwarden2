# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Network-free core shared by the async and sync clients.

Request bodies, response parsing, key unlocking and decryption of server data. Nothing here performs I/O.
"""

from __future__ import annotations

import logging
import uuid
import warnings
from dataclasses import dataclass, field
from enum import IntEnum
from typing import TYPE_CHECKING, Any, TypeVar

from vaultwarden2 import crypto
from vaultwarden2._compat import override
from vaultwarden2._json import JsonObject
from vaultwarden2.crypto import KdfParams, KdfType, SymmetricKey
from vaultwarden2.errors import ApiError, AuthenticationError, CryptoError, RateLimitError, TwoFactorRequiredError, UnsafeWriteError, VaultwardenDataWarning
from vaultwarden2.models import (
  Attachment,
  Card,
  Cipher,
  CipherType,
  Collection,
  CollectionAccess,
  CustomField,
  FieldType,
  Folder,
  Group,
  Identity,
  Login,
  LoginUri,
  Member,
  MemberStatus,
  Organization,
  OrganizationUserType,
  PasswordHistoryEntry,
  Policy,
  PolicyType,
  Profile,
  RepromptType,
  SshKey,
  UriMatch,
  Vault,
)

if TYPE_CHECKING:
  from collections.abc import Callable

  from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

log = logging.getLogger('vaultwarden2')

DEVICE_TYPE_SDK = 21
USER_CLIENT_ID = 'cli'
INTERACTIVE_SCOPE = 'api offline_access'
API_KEY_SCOPE = 'api'
CLIENT_VERSION = '2026.5.0'
"""Sent as ``Bitwarden-Client-Version``. The header name is part of the protocol. Vaultwarden hides newer features (e.g. SSH key items) from older or unknown clients."""
TOKEN_REFRESH_MARGIN = 60.0
"""Seconds before expiry at which the access token is refreshed."""


@dataclass(frozen=True, slots=True, kw_only=True)
class Device:
  """How a client identifies itself to the server; shown in the account's device list.

  Pass the same identifier on every run of a script, so repeated runs count as one device and do not trigger
  "new device" notifications.

  Attributes:
    identifier: A stable unique id (a random UUID by default).
    name: The name shown in the device list.
    type: The device type number. 21 ("SDK") by default.

  Example:
    ```python
    from vaultwarden2 import Device, VaultwardenClient
    vw = VaultwardenClient(url, device=Device(identifier='2f1c6c3e-...', name='nightly-backup'))
    ```
  """

  identifier: str = field(default_factory=lambda: str(uuid.uuid4()))
  name: str = 'python-vaultwarden2'
  type: int = DEVICE_TYPE_SDK


@dataclass(slots=True, kw_only=True)
class UserKeys:
  """Unlocked key material of a session. Never shown in ``repr()``.

  Attributes:
    user_key: The account's user key (encrypts personal items and folders).
    private_key: The account's RSA private key (decrypts shared organization keys), if any.
    org_keys: Organization keys by organization id.
  """

  user_key: SymmetricKey
  private_key: RSAPrivateKey | None = None
  org_keys: dict[str, SymmetricKey] = field(default_factory=dict)

  @override
  def __repr__(self) -> str:
    """Describe the keys without their material.

    Returns:
      The number of organization keys only.
    """
    return f'UserKeys(orgs={len(self.org_keys)})'


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenResponse:
  """A successful response of the token endpoint.

  Attributes:
    access_token: The bearer token for API requests.
    refresh_token: The token to renew the session, if issued.
    expires_in: Lifetime of the access token in seconds.
    data: The full response (keys and KDF information).
  """

  access_token: str = field(repr=False)
  refresh_token: str | None = field(repr=False)
  expires_in: float
  data: JsonObject


# ---------------------------------------------------------------- request bodies


def token_form_password(
  email: str,
  password_hash: str,
  device: Device,
  *,
  two_factor_token: str | None = None,
  two_factor_provider: int | None = None,
  two_factor_remember: bool = False,
) -> dict[str, str]:
  """Form body for the password grant.

  Args:
    email: The account email (normalized).
    password_hash: The authentication hash of the master password.
    device: The client's device identity.
    two_factor_token: A two-step login code, if any.
    two_factor_provider: The provider of the code; the authenticator app by default.
    two_factor_remember: Ask the server to remember the device.

  Returns:
    The form fields.
  """
  form = {
    'grant_type': 'password',
    'username': crypto.normalize_email(email),
    'password': password_hash,
    'scope': INTERACTIVE_SCOPE,
    'client_id': USER_CLIENT_ID,
    'deviceIdentifier': device.identifier,
    'deviceName': device.name,
    'deviceType': str(device.type),
  }
  if two_factor_token is not None:
    form['twoFactorToken'] = two_factor_token
    form['twoFactorProvider'] = str(two_factor_provider if two_factor_provider is not None else 0)
    form['twoFactorRemember'] = '1' if two_factor_remember else '0'
  return form


def token_form_api_key(client_id: str, client_secret: str, device: Device) -> dict[str, str]:
  """Form body for the personal API key (client credentials) grant.

  Args:
    client_id: The API key's client id.
    client_secret: The API key's secret.
    device: The client's device identity.

  Returns:
    The form fields.
  """
  return {
    'grant_type': 'client_credentials',
    'client_id': client_id,
    'client_secret': client_secret,
    'scope': API_KEY_SCOPE,
    'deviceIdentifier': device.identifier,
    'deviceName': device.name,
    'deviceType': str(device.type),
  }


def token_form_refresh(refresh_token: str) -> dict[str, str]:
  """Form body for the refresh grant.

  Args:
    refresh_token: The refresh token.

  Returns:
    The form fields.
  """
  return {'grant_type': 'refresh_token', 'client_id': USER_CLIENT_ID, 'refresh_token': refresh_token}


def kdf_payload(kdf: KdfParams) -> dict[str, int | None]:
  """KDF settings in the shape the account endpoints expect.

  Args:
    kdf: The settings.

  Returns:
    ``kdf``, ``kdfIterations``, ``kdfMemory`` and ``kdfParallelism``.
  """
  return {'kdf': int(kdf.type), 'kdfIterations': kdf.iterations, 'kdfMemory': kdf.memory, 'kdfParallelism': kdf.parallelism}


def validate_kdf(kdf: KdfParams) -> None:
  """Reject KDF settings for a new account or a KDF change before anything is sent.

  The settings must be accepted by vaultwarden (PBKDF2 at least 100000 iterations; Argon2id memory at most
  1024 MiB, parallelism at most 16) *and* by the login check of this library and the official apps (see
  ``check_server_kdf``), so the account can always be logged into again afterwards.

  Args:
    kdf: The settings to set.

  Raises:
    CryptoError: The settings are outside these bounds.
  """
  if kdf.type == KdfType.PBKDF2_SHA256 and kdf.iterations < VAULTWARDEN_PBKDF2_MIN_ITERATIONS:
    raise CryptoError(f'PBKDF2 needs at least {VAULTWARDEN_PBKDF2_MIN_ITERATIONS} iterations')
  try:
    check_server_kdf(kdf)
  except CryptoError as e:
    raise CryptoError(f'KDF settings out of range: {kdf}') from e


def master_password_data(email: str, password: str, kdf: KdfParams, user_key: SymmetricKey) -> dict[str, Any]:
  """``authenticationData`` and ``unlockData`` for a new master password, KDF or email: the user key re-wrapped.

  The result is re-derived and checked before it is returned.

  Args:
    email: The (new) email address, used as salt.
    password: The (new) master password.
    kdf: The (new) KDF settings.
    user_key: The account's user key (unchanged).

  Returns:
    The two request parts.

  Raises:
    UnsafeWriteError: The self-check failed.
  """
  salt = crypto.normalize_email(email)
  master_key = crypto.make_master_key(password, salt, kdf)
  kdf_json = kdf_payload(kdf)
  data = {
    'authenticationData': {'salt': salt, 'kdf': kdf_json, 'masterPasswordAuthenticationHash': crypto.master_password_hash(master_key, password)},
    'unlockData': {'salt': salt, 'kdf': kdf_json, 'masterKeyWrappedUserKey': str(crypto.encrypt(user_key.to_bytes(), SymmetricKey.stretch(master_key)))},
  }
  _verify_master_password_data(data, password, user_key)
  return data


def _verify_master_password_data(data: dict[str, Any], password: str, user_key: SymmetricKey) -> None:
  """Re-derive everything from the payload itself: the server must be able to authenticate and unlock with it.

  Args:
    data: The payload from ``master_password_data``.
    password: The master password.
    user_key: The expected user key.

  Raises:
    UnsafeWriteError: The hash or the wrapped user key does not match.
  """
  unlock_info = data['unlockData']
  kdf = parse_kdf(JsonObject(unlock_info['kdf']))
  master_key = crypto.make_master_key(password, unlock_info['salt'], kdf)
  ok = (
    crypto.master_password_hash(master_key, password) == data['authenticationData']['masterPasswordAuthenticationHash']
    and crypto.decrypt_user_key(unlock_info['masterKeyWrappedUserKey'], master_key) == user_key
  )
  if not ok:  # pragma: no cover - defensive
    raise UnsafeWriteError('master password payload self-check failed; nothing sent')


def register_payload(email: str, password: str, kdf: KdfParams, email_verification_token: str, hint: str | None = None) -> dict[str, Any]:
  """Body for ``/identity/accounts/register/finish``: new user key and RSA key pair, wrapped with the master key.

  Args:
    email: The new account's email.
    password: The master password.
    kdf: The KDF settings.
    email_verification_token: The token from the verification step.
    hint: The master password hint.

  Returns:
    The request body.

  Raises:
    CryptoError: ``kdf`` is outside the supported range (see ``validate_kdf``).
  """
  validate_kdf(kdf)
  master_key = crypto.make_master_key(password, email, kdf)
  user_key = SymmetricKey.generate()
  public_key, encrypted_private_key = crypto.generate_key_pair(user_key)
  return {
    'email': crypto.normalize_email(email),
    'masterPasswordHash': crypto.master_password_hash(master_key, password),
    'masterPasswordHint': hint,
    'key': str(crypto.encrypt(user_key.to_bytes(), SymmetricKey.stretch(master_key))),
    'keys': {'publicKey': public_key, 'encryptedPrivateKey': encrypted_private_key},
    'emailVerificationToken': email_verification_token,
    **kdf_payload(kdf),
  }


# ---------------------------------------------------------------- response parsing


def error_message(body: Any) -> str:
  """A human-readable message from an error response.

  Args:
    body: The decoded response body.

  Returns:
    The best available message.
  """
  obj = JsonObject(body)
  model = obj.obj('errorModel')
  for candidate in (model.get_str('message') if model else None, obj.get_str('error_description'), obj.get_str('message'), obj.get_str('error')):
    if candidate:
      return candidate
  return str(body)[:200] if body else 'no details'


def raise_for_status(status_code: int, body: Any) -> None:
  """Raise the matching exception for a non-2xx response.

  Args:
    status_code: The HTTP status.
    body: The decoded response body.

  Raises:
    AuthenticationError: HTTP 401.
    RateLimitError: HTTP 429.
    ApiError: Any other non-2xx status.
  """
  if status_code == 401:
    raise AuthenticationError(error_message(body))
  if status_code == 429:
    raise RateLimitError(status_code, error_message(body))
  if not 200 <= status_code < 300:
    raise ApiError(status_code, error_message(body))


def parse_token_response(status_code: int, body: Any) -> TokenResponse:
  """Parse a token endpoint response.

  Args:
    status_code: The HTTP status.
    body: The decoded response body.

  Returns:
    The tokens and data.

  Raises:
    TwoFactorRequiredError: The account needs a second factor.
    AuthenticationError: Wrong credentials, or no access token in the response.
    RateLimitError: HTTP 429.
    ApiError: Any other failure.
  """
  obj = JsonObject(body)
  if status_code != 200:
    if 'TwoFactorProviders' in obj:
      providers = [int(p) for p in obj.strs('TwoFactorProviders') if p.isascii() and p.isdigit()]
      if not providers:
        providers = [p for p in (obj.get('TwoFactorProviders') or []) if isinstance(p, int)]
      raise TwoFactorRequiredError(providers)
    if status_code in {400, 401}:
      raise AuthenticationError(error_message(body))
    raise_for_status(status_code, body)
    raise ApiError(status_code, error_message(body))
  access_token = obj.get_str('access_token')
  if not access_token:
    raise AuthenticationError('token response without access_token')
  return TokenResponse(
    access_token=access_token,
    refresh_token=obj.get_str('refresh_token'),
    expires_in=float(obj.get_int('expires_in') or 3600),
    data=obj,
  )


def parse_kdf(obj: JsonObject) -> KdfParams:
  """KDF settings from a prelogin or token response, checked against safe bounds.

  Accepts the flat ``kdf*`` keys and the nested ``Kdf`` object.

  Args:
    obj: The response object.

  Returns:
    The settings.

  Raises:
    AuthenticationError: The response holds no KDF settings.
    CryptoError: Unknown KDF type, or settings outside the safe bounds (see ``check_server_kdf``).
  """
  nested = obj.obj('Kdf')
  if nested is not None:
    kdf_type, iterations = nested.get_int('KdfType'), nested.get_int('Iterations')
    memory, parallelism = nested.get_int('Memory'), nested.get_int('Parallelism')
  else:
    kdf_type, iterations = obj.get_int('kdf'), obj.get_int('kdfIterations')
    memory, parallelism = obj.get_int('kdfMemory'), obj.get_int('kdfParallelism')
  if kdf_type is None or iterations is None:
    raise AuthenticationError('server did not return KDF parameters')
  try:
    kdf = KdfType(kdf_type)
  except ValueError as e:
    raise CryptoError(f'unsupported KDF type {kdf_type}') from e
  params = KdfParams(type=kdf, iterations=iterations, memory=memory, parallelism=parallelism)
  check_server_kdf(params)
  return params


# Minimums as in the official apps' login check (PBKDF2KdfConfig / Argon2KdfConfig.validateKdfConfigForPrelogin
# in bitwarden/clients): lower values are treated as a downgrade attack.
PBKDF2_LOGIN_MIN_ITERATIONS = 5_000
ARGON2_LOGIN_MIN_ITERATIONS = 2
ARGON2_LOGIN_MIN_MEMORY_MIB = 16
ARGON2_LOGIN_MIN_PARALLELISM = 1
# Maximums are this library's own protection against resource exhaustion (the official apps check none at
# login). They equal the largest values the official apps allow when changing the KDF.
PBKDF2_MAX_ITERATIONS = 2_000_000
ARGON2_MAX_ITERATIONS = 10
ARGON2_MAX_MEMORY_MIB = 1024
ARGON2_MAX_PARALLELISM = 16
VAULTWARDEN_PBKDF2_MIN_ITERATIONS = 100_000
"""vaultwarden refuses to set fewer PBKDF2 iterations (existing legacy accounts may still have fewer)."""


def check_server_kdf(kdf: KdfParams) -> None:
  """Refuse KDF settings from the server that are too weak or too expensive, before any key is derived.

  Too weak: a malicious server could make the login hash cheap to brute-force (downgrade). The minimums are
  those of the official apps: PBKDF2 5000 iterations; Argon2id 2 iterations, 16 MiB, 1 lane. Too expensive:
  it could make the client spend unbounded CPU or memory. The maximums (PBKDF2 2000000; Argon2id 10 iterations,
  1024 MiB, 16 lanes) are this library's own limit; they equal the largest values the official apps allow
  when changing the KDF, so every account set up with them still works.

  Args:
    kdf: The settings announced by the server.

  Raises:
    CryptoError: The settings are outside the bounds.
  """
  if kdf.type == KdfType.PBKDF2_SHA256:
    ok = PBKDF2_LOGIN_MIN_ITERATIONS <= kdf.iterations <= PBKDF2_MAX_ITERATIONS
  else:
    ok = (
      ARGON2_LOGIN_MIN_ITERATIONS <= kdf.iterations <= ARGON2_MAX_ITERATIONS
      and kdf.memory is not None
      and ARGON2_LOGIN_MIN_MEMORY_MIB <= kdf.memory <= ARGON2_MAX_MEMORY_MIB
      and kdf.parallelism is not None
      and ARGON2_LOGIN_MIN_PARALLELISM <= kdf.parallelism <= ARGON2_MAX_PARALLELISM
    )
  if not ok:
    raise CryptoError(f'server sent unsafe KDF settings ({kdf}); refusing to derive keys')


def kdf_and_salt_from_token(data: JsonObject) -> tuple[KdfParams, str] | None:
  """KDF settings and salt from ``UserDecryptionOptions.MasterPasswordUnlock`` of a token response.

  Args:
    data: The token response.

  Returns:
    ``(kdf, salt)``, or None if the response does not include them.
  """
  options = data.obj('UserDecryptionOptions')
  unlock_info = options.obj('MasterPasswordUnlock') if options else None
  salt = unlock_info.get_str('Salt') if unlock_info else None
  if unlock_info is None or not salt:
    return None
  return parse_kdf(unlock_info), salt


def unlock(master_key: bytes, protected_user_key: str | None, encrypted_private_key: str | None) -> UserKeys:
  """Unwrap the user key and the RSA private key with the master key.

  Args:
    master_key: The master key.
    protected_user_key: The protected user key from the server.
    encrypted_private_key: The encrypted private key, if any.

  Returns:
    The unlocked keys.

  Raises:
    AuthenticationError: No user key in the response, or it cannot be unwrapped (wrong master password).
  """
  if not protected_user_key:
    raise AuthenticationError('server did not return the protected user key')
  try:
    user_key = crypto.decrypt_user_key(protected_user_key, master_key)
  except CryptoError as e:
    raise AuthenticationError('could not unlock the vault: wrong master password?') from e
  private_key = crypto.load_private_key(encrypted_private_key, user_key) if encrypted_private_key else None
  return UserKeys(user_key=user_key, private_key=private_key)


# ---------------------------------------------------------------- vault decryption

E = TypeVar('E', bound=IntEnum)


def _enum(enum_cls: type[E], value: int | None, where: str = '') -> E | int | None:
  """Convert a number to an enum member; unknown numbers are kept (and logged).

  Args:
    enum_cls: The enum.
    value: The number, or None.
    where: Location for the log message.

  Returns:
    The member, the number itself if unknown, or None.
  """
  if value is None:
    return None
  try:
    return enum_cls(value)
  except ValueError:
    log.warning('%s: unknown %s value %d (kept as is)', where or '?', enum_cls.__name__, value)
    return value


def _dec(obj: JsonObject, name: str, key: SymmetricKey) -> str | None:
  """Decrypt a field; unexpected types are recorded as issues and an empty string stays empty.

  Args:
    obj: The JSON object holding the field.
    name: The field name.
    key: The key.

  Returns:
    The plaintext, ``''`` or None.
  """
  value = obj.get(name)
  if value is None:
    return None
  if not isinstance(value, str):
    obj.issue(name, f'expected an encrypted string, got {type(value).__name__}')
    return None
  if value == '':
    return ''
  return crypto.decrypt_str(value, key)


def _dec_any(value: Any, key: SymmetricKey) -> Any:
  """Recursively decrypt every encrypted string in a JSON value (item types without a model, passkeys).

  Args:
    value: The JSON value.
    key: The key.

  Returns:
    The value with every encrypted string decrypted.
  """
  if crypto.is_enc_string(value):
    return crypto.decrypt_str(value, key)
  if isinstance(value, dict):
    return {k: _dec_any(v, key) for k, v in value.items()}
  if isinstance(value, list):
    return [_dec_any(v, key) for v in value]
  return value


def load_org_keys(profile: JsonObject, keys: UserKeys) -> list[str]:
  """Decrypt the organization keys from a profile into ``keys.org_keys``.

  Args:
    profile: The profile JSON with its ``organizations``.
    keys: The unlocked keys of the session.

  Returns:
    The ids of organizations whose key could not be decrypted.
  """
  failed = []
  for org in profile.objs('organizations'):
    org_id, enc_key = org.get_str('id'), org.get_str('key')
    if not org_id or not enc_key or keys.private_key is None:
      continue
    try:
      keys.org_keys[org_id] = SymmetricKey.from_bytes(crypto.rsa_decrypt(enc_key, keys.private_key))
    except CryptoError:
      failed.append(org_id)
  return failed


def cipher_key(obj: JsonObject, keys: UserKeys) -> SymmetricKey:
  """The key that decrypts an item: its own item key if present, else the organization or user key.

  Args:
    obj: The item JSON.
    keys: The unlocked keys of the session.

  Returns:
    The key.

  Raises:
    CryptoError: The organization key is missing, or the item key cannot be unwrapped.
  """
  org_id = obj.get_str('organizationId')
  if org_id:
    if org_id not in keys.org_keys:
      raise CryptoError(f'no key for organization {org_id}')
    base = keys.org_keys[org_id]
  else:
    base = keys.user_key
  item_key = obj.get_str('key')
  return SymmetricKey.from_bytes(crypto.decrypt(item_key, base)) if item_key else base


def _login(obj: JsonObject, key: SymmetricKey) -> Login:
  """Decrypt the login part of an item.

  Args:
    obj: The ``login`` JSON.
    key: The item key.

  Returns:
    The login.
  """
  return Login(
    username=_dec(obj, 'username', key),
    password=_dec(obj, 'password', key),
    totp=_dec(obj, 'totp', key),
    uris=tuple(LoginUri(uri=_dec(u, 'uri', key), match=_enum(UriMatch, u.get_int('match'))) for u in obj.objs('uris')),
    password_revision_date=obj.get_datetime('passwordRevisionDate'),
    fido2_credentials=tuple(_dec_any(c.raw, key) for c in obj.objs('fido2Credentials')),
  )


def _card(obj: JsonObject, key: SymmetricKey) -> Card:
  """Decrypt the card part of an item.

  Args:
    obj: The ``card`` JSON.
    key: The item key.

  Returns:
    The card.
  """
  return Card(
    cardholder_name=_dec(obj, 'cardholderName', key),
    brand=_dec(obj, 'brand', key),
    number=_dec(obj, 'number', key),
    exp_month=_dec(obj, 'expMonth', key),
    exp_year=_dec(obj, 'expYear', key),
    code=_dec(obj, 'code', key),
  )


IDENTITY_FIELDS = {
  'title': 'title',
  'first_name': 'firstName',
  'middle_name': 'middleName',
  'last_name': 'lastName',
  'address1': 'address1',
  'address2': 'address2',
  'address3': 'address3',
  'city': 'city',
  'state': 'state',
  'postal_code': 'postalCode',
  'country': 'country',
  'company': 'company',
  'email': 'email',
  'phone': 'phone',
  'ssn': 'ssn',
  'username': 'username',
  'passport_number': 'passportNumber',
  'license_number': 'licenseNumber',
}


def _identity(obj: JsonObject, key: SymmetricKey) -> Identity:
  """Decrypt the identity part of an item.

  Args:
    obj: The ``identity`` JSON.
    key: The item key.

  Returns:
    The identity.
  """
  return Identity(**{attr: _dec(obj, json_key, key) for attr, json_key in IDENTITY_FIELDS.items()})


def _ssh_key(obj: JsonObject, key: SymmetricKey) -> SshKey:
  """Decrypt the SSH key part of an item.

  Args:
    obj: The ``sshKey`` JSON.
    key: The item key.

  Returns:
    The SSH key.
  """
  return SshKey(
    private_key=_dec(obj, 'privateKey', key),
    public_key=_dec(obj, 'publicKey', key),
    key_fingerprint=_dec(obj, 'keyFingerprint', key),
  )


TYPE_OBJECT_KEYS = {CipherType.LOGIN: 'login', CipherType.CARD: 'card', CipherType.IDENTITY: 'identity', CipherType.SSH_KEY: 'sshKey'}
"""JSON key of the type data of each modelled item type that must carry one (secure notes are always filled in)."""


def decrypt_cipher(raw: Any, keys: UserKeys) -> Cipher:
  """Decrypt one item.

  Parts that are present but cannot be interpreted are listed in ``Cipher.issues`` and logged.

  Args:
    raw: The item JSON.
    keys: The unlocked keys of the session.

  Returns:
    The decrypted item.

  Raises:
    CryptoError: The item has no id or cannot be decrypted.
  """
  raw_id = raw.get('id') if isinstance(raw, dict) else None
  obj = JsonObject(raw, path=f'cipher {raw_id}')
  cipher_id = obj.get_str('id')
  if not cipher_id:
    raise CryptoError('cipher without id')
  key = cipher_key(obj, keys)
  ctype = _enum(CipherType, obj.get_int('type'), obj.path)
  type_key = TYPE_OBJECT_KEYS.get(ctype) if isinstance(ctype, CipherType) else None
  if type_key is not None and obj.get(type_key) is None:
    # vaultwarden answers null for type data it considers invalid (an SSH key with an empty field), so the stored
    # data is unknown here; recorded as an issue so that no update overwrites it.
    obj.issue(type_key, 'missing (the server hides type data it considers invalid)')
  login = card = identity = ssh_key = None
  secure_note_type = None
  data: dict[str, Any] = {}
  if ctype == CipherType.LOGIN and (sub := obj.obj('login')):
    login = _login(sub, key)
  elif ctype == CipherType.SECURE_NOTE:
    sub = obj.obj('secureNote')
    secure_note_type = sub.get_int('type') if sub else 0
  elif ctype == CipherType.CARD and (sub := obj.obj('card')):
    card = _card(sub, key)
  elif ctype == CipherType.IDENTITY and (sub := obj.obj('identity')):
    identity = _identity(sub, key)
  elif ctype == CipherType.SSH_KEY and (sub := obj.obj('sshKey')):
    ssh_key = _ssh_key(sub, key)
  else:
    # Types without a dedicated model: decrypt whatever type object is present.
    known = {'login', 'securenote', 'card', 'identity', 'sshkey'}
    for name, value in obj.raw.items():
      if isinstance(value, dict) and name.lower() not in known and name.lower() != 'permissions':
        data[name] = _dec_any(value, key)
  return Cipher(
    id=cipher_id,
    type=ctype if ctype is not None else 0,
    name=_dec(obj, 'name', key),
    notes=_dec(obj, 'notes', key),
    organization_id=obj.get_str('organizationId'),
    folder_id=obj.get_str('folderId'),
    favorite=obj.get_bool('favorite'),
    reprompt=_enum(RepromptType, obj.get_int('reprompt')) or RepromptType.NONE,
    login=login,
    secure_note_type=secure_note_type,
    card=card,
    identity=identity,
    ssh_key=ssh_key,
    data=data,
    fields=tuple(
      CustomField(
        name=_dec(f, 'name', key),
        value=_dec(f, 'value', key),
        type=_enum(FieldType, f.get_int('type')) or FieldType.TEXT,
        linked_id=f.get_int('linkedId'),
      )
      for f in obj.objs('fields')
    ),
    password_history=tuple(
      PasswordHistoryEntry(password=_dec(p, 'password', key), last_used_date=p.get_datetime('lastUsedDate')) for p in obj.objs('passwordHistory')
    ),
    attachments=tuple(
      Attachment(id=a.get_str('id') or '', file_name=_dec(a, 'fileName', key), size=a.get_int('size'), url=a.get_str('url'), key=a.get_str('key'))
      for a in obj.objs('attachments')
    ),
    collection_ids=tuple(obj.strs('collectionIds')),
    creation_date=obj.get_datetime('creationDate'),
    revision_date=obj.get_datetime('revisionDate'),
    deleted_date=obj.get_datetime('deletedDate'),
    archived_date=obj.get_datetime('archivedDate'),
    edit=obj.get_bool('edit', default=True),
    view_password=obj.get_bool('viewPassword', default=True),
    issues=_logged(obj.issues),
    raw=obj.raw,
  )


def _logged(issues: list[str]) -> tuple[str, ...]:
  """Log each issue on the ``vaultwarden2`` logger.

  Args:
    issues: The recorded issues.

  Returns:
    The issues as tuple.
  """
  for issue in issues:
    log.warning('cannot interpret server data: %s', issue)
  return tuple(issues)


def warn_summary(ciphers: list[Cipher] | tuple[Cipher, ...], undecryptable: list[str] | tuple[str, ...] = ()) -> None:
  """Issue one ``VaultwardenDataWarning`` for a read that met problems (details were logged per item).

  Args:
    ciphers: The decrypted items.
    undecryptable: Ids of items that could not be decrypted.
  """
  with_issues = sum(1 for c in ciphers if c.issues)
  if undecryptable or with_issues:
    warnings.warn(
      f'{len(undecryptable)} item(s) could not be decrypted, {with_issues} item(s) have uninterpretable parts '
      "(details on the 'vaultwarden2' logger; such parts are never modified)",
      VaultwardenDataWarning,
      stacklevel=3,
    )


def decrypt_ciphers(raws: list[Any], keys: UserKeys) -> list[Cipher]:
  """Decrypt many items; warn once if some have uninterpretable parts.

  Args:
    raws: The item JSON objects.
    keys: The unlocked keys of the session.

  Returns:
    The decrypted items.

  Raises:
    CryptoError: An item cannot be decrypted.
  """
  ciphers = [decrypt_cipher(raw, keys) for raw in raws]
  warn_summary(ciphers)
  return ciphers


def decrypt_folder(raw: Any, keys: UserKeys) -> Folder:
  """Decrypt a folder.

  Args:
    raw: The folder JSON.
    keys: The unlocked keys of the session.

  Returns:
    The folder.
  """
  obj = JsonObject(raw)
  return Folder(id=obj.get_str('id') or '', name=_dec(obj, 'name', keys.user_key), revision_date=obj.get_datetime('revisionDate'), raw=obj.raw)


def decrypt_collection(raw: Any, keys: UserKeys) -> Collection:
  """Decrypt a collection.

  Args:
    raw: The collection JSON.
    keys: The unlocked keys of the session.

  Returns:
    The collection.

  Raises:
    CryptoError: The organization key is not available.
  """
  obj = JsonObject(raw)
  org_id = obj.get_str('organizationId') or ''
  if org_id not in keys.org_keys:
    raise CryptoError(f'no key for organization {org_id}')
  return Collection(
    id=obj.get_str('id') or '',
    organization_id=org_id,
    name=_dec(obj, 'name', keys.org_keys[org_id]),
    external_id=obj.get_str('externalId'),
    read_only=obj.get_bool('readOnly'),
    hide_passwords=obj.get_bool('hidePasswords'),
    manage=obj.get_bool('manage'),
    raw=obj.raw,
  )


def parse_member(raw: Any, organization_id: str) -> Member:
  """Parse an organization member entry.

  Args:
    raw: The member JSON.
    organization_id: The organization.

  Returns:
    The membership.
  """
  obj = JsonObject(raw)
  return Member(
    id=obj.get_str('id') or '',
    organization_id=organization_id,
    user_id=obj.get_str('userId'),
    email=obj.get_str('email'),
    name=obj.get_str('name'),
    type=_enum(OrganizationUserType, obj.get_int('type')),
    status=_enum(MemberStatus, obj.get_int('status')),
    collections=tuple(
      CollectionAccess(id=c.get_str('id') or '', read_only=c.get_bool('readOnly'), hide_passwords=c.get_bool('hidePasswords'), manage=c.get_bool('manage'))
      for c in obj.objs('collections')
    ),
    raw=obj.raw,
  )


def organization_payload(name: str, billing_email: str, collection_name: str, user_public_key: RSAPublicKey) -> tuple[dict[str, Any], SymmetricKey]:
  """Body for creating an organization, and the new organization key.

  The organization key is shared with the creator by encrypting it to their public key; the organization's own
  RSA key pair is generated too, its private part wrapped with the organization key.

  Args:
    name: The organization name.
    billing_email: The billing contact.
    collection_name: The name of the first collection.
    user_public_key: The creator's public key.

  Returns:
    ``(request body, organization key)``.
  """
  org_key = SymmetricKey.generate()
  org_public, org_private_encrypted = crypto.generate_key_pair(org_key)
  return {
    'name': name,
    'billingEmail': billing_email,
    'collectionName': str(crypto.encrypt(collection_name, org_key)),
    'key': str(crypto.rsa_encrypt(org_key.to_bytes(), user_public_key)),
    'keys': {'publicKey': org_public, 'encryptedPrivateKey': org_private_encrypted},
    'planType': 0,
  }, org_key


def collection_access_payload(access: CollectionAccess) -> dict[str, Any]:
  """One entry of a collection access list as the server expects it.

  Args:
    access: The access rights.

  Returns:
    The JSON entry.
  """
  return {'id': access.id, 'readOnly': access.read_only, 'hidePasswords': access.hide_passwords, 'manage': access.manage}


def parse_collection_access(obj: JsonObject) -> CollectionAccess:
  """Parse a collection access entry.

  Args:
    obj: The entry JSON.

  Returns:
    The access rights.
  """
  return CollectionAccess(
    id=obj.get_str('id') or '', read_only=obj.get_bool('readOnly'), hide_passwords=obj.get_bool('hidePasswords'), manage=obj.get_bool('manage')
  )


def parse_group(raw: Any, organization_id: str) -> Group:
  """Parse an organization group.

  Args:
    raw: The group JSON.
    organization_id: The organization.

  Returns:
    The group.
  """
  obj = JsonObject(raw)
  return Group(
    id=obj.get_str('id') or '',
    organization_id=organization_id,
    name=obj.get_str('name') or '',
    external_id=obj.get_str('externalId'),
    collections=tuple(parse_collection_access(c) for c in obj.objs('collections')),
    raw=obj.raw,
  )


def parse_policy(raw: Any) -> Policy:
  """Parse an organization policy.

  Args:
    raw: The policy JSON.

  Returns:
    The policy.
  """
  obj = JsonObject(raw)
  data = obj.get('data')
  return Policy(type=_enum(PolicyType, obj.get_int('type')) or 0, enabled=obj.get_bool('enabled'), data=data if isinstance(data, dict) else None, raw=obj.raw)


def parse_organization(obj: JsonObject) -> Organization:
  """Parse a membership entry of the profile (organization names are not encrypted).

  Args:
    obj: The organization JSON.

  Returns:
    The organization.
  """
  return Organization(
    id=obj.get_str('id') or '',
    name=obj.get_str('name'),
    type=_enum(OrganizationUserType, obj.get_int('type')),
    status=obj.get_int('status'),
    enabled=obj.get_bool('enabled', default=True),
    raw=obj.raw,
  )


def parse_profile(obj: JsonObject) -> Profile:
  """Parse the account profile.

  Args:
    obj: The profile JSON.

  Returns:
    The profile.
  """
  return Profile(
    id=obj.get_str('id') or '',
    email=obj.get_str('email') or '',
    name=obj.get_str('name'),
    email_verified=obj.get_bool('emailVerified'),
    premium=obj.get_bool('premium'),
    raw=obj.raw,
  )


T = TypeVar('T')


def _decrypt_each(kind: str, source: list[JsonObject], decrypt: Callable[[Any, UserKeys], T], keys: UserKeys, failed: list[str]) -> list[T]:
  """Decrypt a list of objects, logging and collecting the ids of those that fail.

  Args:
    kind: What the objects are, for log messages.
    source: The JSON objects.
    decrypt: The decryption function.
    keys: The unlocked keys of the session.
    failed: Receives the ids of objects that could not be decrypted.

  Returns:
    The decrypted objects.
  """
  result = []
  for raw in source:
    try:
      result.append(decrypt(raw.raw, keys))
    except (CryptoError, ValueError, TypeError) as e:  # one malformed object must not hide all the others
      log.warning('cannot decrypt %s %s: %s', kind, raw.get_str('id') or '?', e)
      failed.append(raw.get_str('id') or '?')
  return result


def decrypt_vault(sync_body: Any, keys: UserKeys) -> Vault:
  """Decrypt a ``/api/sync`` response.

  Objects that fail to decrypt are logged and listed in ``Vault.undecryptable``; one summary warning is issued.

  Args:
    sync_body: The sync response.
    keys: The unlocked keys of the session.

  Returns:
    The decrypted vault.
  """
  sync = JsonObject(sync_body)
  profile = sync.obj('profile') or JsonObject({})
  undecryptable = load_org_keys(profile, keys)
  for org_id in undecryptable:
    log.warning('cannot decrypt the key of organization %s', org_id)
  folders = _decrypt_each('folder', sync.objs('folders'), decrypt_folder, keys, undecryptable)
  ciphers = _decrypt_each('item', sync.objs('ciphers'), decrypt_cipher, keys, undecryptable)
  collections = _decrypt_each('collection', sync.objs('collections'), decrypt_collection, keys, undecryptable)
  warn_summary(ciphers, undecryptable)
  return Vault(
    profile=parse_profile(profile),
    folders=tuple(folders),
    ciphers=tuple(ciphers),
    collections=tuple(collections),
    organizations=tuple(parse_organization(o) for o in profile.objs('organizations')),
    undecryptable=tuple(undecryptable),
  )
