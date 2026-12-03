# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Safe item updates: three-way merge onto the current server version, and verification before upload.

The server stores an item's content as one blob and replaces it on every update, so the client must make
sure nothing is lost. Rules enforced here:

* The upload is built from the **current server version**; only the units the caller changed are
  re-encrypted, every other unit keeps the server's ciphertext byte for byte.
* A unit the caller changed that also changed on the server since it was read is a conflict.
* Units with recorded parse issues (see ``Cipher.issues``) are never written.
* Before anything is sent, the payload is decrypted again and every unit is compared with the expected
  result. Any mismatch aborts the write.
"""

from __future__ import annotations

import copy
import dataclasses
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import IntEnum
from typing import TYPE_CHECKING, Any

from vaultwarden2 import crypto
from vaultwarden2._core import IDENTITY_FIELDS, TYPE_OBJECT_KEYS, cipher_key, decrypt_cipher
from vaultwarden2._encode import PASSWORD_HISTORY_SIZE, _encode_generic, format_date
from vaultwarden2._json import JsonObject
from vaultwarden2.crypto import SymmetricKey
from vaultwarden2.errors import ConflictError, CryptoError, UnsafeWriteError
from vaultwarden2.models import Cipher, CipherType, PasswordHistoryEntry

if TYPE_CHECKING:
  from collections.abc import Callable

  from vaultwarden2._core import UserKeys

RESPONSE_ONLY = ('object', 'attachments', 'permissions', 'edit', 'viewPassword', 'organizationUseTotp', 'collectionIds')


# ---------------------------------------------------------------- canonical form (for diffing and verification)


def canon(value: Any) -> Any:
  """A comparable form of a model value, used for diffing and verification.

  Args:
    value: A model, enum, datetime, collection or plain value.

  Returns:
    Dataclasses as dicts (without ``raw``), datetimes as the millisecond string the server stores, enums as ints,
    tuples as lists; everything else unchanged.
  """
  if dataclasses.is_dataclass(value) and not isinstance(value, type):
    return {f.name: canon(getattr(value, f.name)) for f in dataclasses.fields(value) if f.name != 'raw'}
  if isinstance(value, datetime):
    return format_date(value)
  if isinstance(value, IntEnum):
    return int(value)
  if isinstance(value, tuple | list):
    return [canon(v) for v in value]
  if isinstance(value, dict):
    return {k: canon(v) for k, v in value.items()}
  return value


# ---------------------------------------------------------------- update units


@dataclass(frozen=True, slots=True)
class Unit:
  """One independently updatable part of an item.

  Attributes:
    name: The unit name, for example ``login.password``.
    path: Where the unit lives in the item JSON, for example ``('login', 'password')``.
    get: Reads the unit's value from a decrypted item.
    kind: How the unit is encoded: ``enc`` (encrypted string), ``plain``, ``date``, ``uris``, ``fields``,
      ``history`` or ``generic`` (re-encrypt changed parts of an arbitrary structure).
  """

  name: str
  path: tuple[str, ...]
  get: Callable[[Cipher], Any]
  kind: str


def _sub(attr: str, field: str) -> Callable[[Cipher], Any]:
  """Getter for an attribute of an item's sub-object (for example ``login.username``).

  Args:
    attr: The sub-object attribute of the item (``login``, ``card``, ...).
    field: The attribute of the sub-object.

  Returns:
    A function reading the value, or None when the sub-object is missing.
  """
  return lambda c: getattr(getattr(c, attr), field) if getattr(c, attr) is not None else None


def _data(name: str) -> Callable[[Cipher], Any]:
  """Getter for one key of ``Cipher.data`` (item types without a dedicated model).

  Args:
    name: The JSON key.

  Returns:
    A function reading the value.
  """
  return lambda c: c.data.get(name)


def units_for(cipher: Cipher) -> list[Unit]:
  """All update units of an item, depending on its type.

  Args:
    cipher: The item.

  Returns:
    The units: common ones (name, notes, folder, ...) plus the type-specific ones.
  """
  units = [
    Unit('name', ('name',), lambda c: c.name, 'enc'),
    Unit('notes', ('notes',), lambda c: c.notes, 'enc'),
    Unit('folder_id', ('folderId',), lambda c: c.folder_id, 'plain'),
    Unit('favorite', ('favorite',), lambda c: c.favorite, 'plain'),
    Unit('reprompt', ('reprompt',), lambda c: int(c.reprompt), 'plain'),
    Unit('fields', ('fields',), lambda c: c.fields, 'fields'),
    Unit('password_history', ('passwordHistory',), lambda c: c.password_history, 'history'),
  ]
  if cipher.type == CipherType.LOGIN:
    for attr, key in (('username', 'username'), ('password', 'password'), ('totp', 'totp')):
      units.append(Unit(f'login.{attr}', ('login', key), _sub('login', attr), 'enc'))
    units += [
      Unit('login.uris', ('login', 'uris'), _sub('login', 'uris'), 'uris'),
      Unit('login.password_revision_date', ('login', 'passwordRevisionDate'), _sub('login', 'password_revision_date'), 'date'),
      Unit('login.fido2_credentials', ('login', 'fido2Credentials'), _sub('login', 'fido2_credentials'), 'generic'),
    ]
  elif cipher.type == CipherType.SECURE_NOTE:
    units.append(Unit('secure_note_type', ('secureNote', 'type'), lambda c: c.secure_note_type, 'plain'))
  elif cipher.type == CipherType.CARD:
    for attr, key in (
      ('cardholder_name', 'cardholderName'),
      ('brand', 'brand'),
      ('number', 'number'),
      ('exp_month', 'expMonth'),
      ('exp_year', 'expYear'),
      ('code', 'code'),
    ):
      units.append(Unit(f'card.{attr}', ('card', key), _sub('card', attr), 'enc'))
  elif cipher.type == CipherType.IDENTITY:
    for attr, key in IDENTITY_FIELDS.items():
      units.append(Unit(f'identity.{attr}', ('identity', key), _sub('identity', attr), 'enc'))
  elif cipher.type == CipherType.SSH_KEY:
    for attr, key in (('private_key', 'privateKey'), ('public_key', 'publicKey'), ('key_fingerprint', 'keyFingerprint')):
      units.append(Unit(f'ssh_key.{attr}', ('sshKey', key), _sub('ssh_key', attr), 'enc'))
  else:
    for name in cipher.data:
      units.append(Unit(f'data.{name}', (name,), _data(name), 'generic'))
  return units


def _unit_has_issue(unit: Unit, cipher: Cipher) -> bool:
  """Whether recorded parse issues concern a unit.

  Args:
    unit: The unit.
    cipher: The item with its ``issues``.

  Returns:
    True if an issue path lies inside the unit's JSON path.
  """
  prefix = '.' + '.'.join(unit.path)
  return any(prefix.lower() in issue.lower().split(':', 1)[0] for issue in cipher.issues)


# ---------------------------------------------------------------- JSON path helpers


def _find_key(d: dict[str, Any], key: str) -> str:
  """The existing spelling of a key in a dict, matched case-insensitively.

  Args:
    d: The dict.
    key: The key.

  Returns:
    The existing key, or ``key`` itself if absent.
  """
  return next((k for k in d if k.lower() == key.lower()), key)


def _get_path(d: Any, path: tuple[str, ...]) -> Any:
  """Read a value at a path of case-insensitive keys.

  Args:
    d: The JSON value.
    path: The keys.

  Returns:
    The value, or None if any step is missing.
  """
  for key in path:
    if not isinstance(d, dict):
      return None
    d = d.get(_find_key(d, key))
  return d


def _set_path(d: dict[str, Any], path: tuple[str, ...], value: Any) -> None:
  """Write a value at a path of case-insensitive keys, creating missing objects.

  Args:
    d: The JSON object to modify.
    path: The keys.
    value: The value to write.
  """
  for key in path[:-1]:
    k = _find_key(d, key)
    if not isinstance(d.get(k), dict):
      d[k] = {}
    d = d[k]
  d[_find_key(d, path[-1])] = value


# ---------------------------------------------------------------- unit encoders


def _enc(value: str | None, key: SymmetricKey) -> str | None:
  """Encrypt a string field; None stays None and an empty string stays empty.

  Args:
    value: The plaintext.
    key: The item key.

  Returns:
    The encrypted string, ``''`` or None.
  """
  if value is None:
    return None
  return '' if value == '' else str(crypto.encrypt(value, key))


def _decrypt_or_none(value: Any, key: SymmetricKey) -> str | None:
  """Decrypt a value if possible, for matching existing entries.

  Args:
    value: A value from the server JSON.
    key: The item key.

  Returns:
    The plaintext, or None if the value is not decryptable text.
  """
  if not isinstance(value, str) or not value:
    return None
  try:
    return crypto.decrypt_str(value, key)
  except CryptoError:
    return None


def _encode_unit(unit: Unit, value: Any, current_raw: Any, key: SymmetricKey) -> Any:
  """Encode a unit's new value for the upload.

  Args:
    unit: The unit.
    value: The new value from the edited item.
    current_raw: The current server JSON of the item (for keeping unknown parts).
    key: The item key.

  Returns:
    The JSON value to write at the unit's path.
  """
  raw = _get_path(current_raw, unit.path)
  if unit.kind == 'enc':
    return _enc(value, key)
  if unit.kind == 'plain':
    return value
  if unit.kind == 'date':
    return format_date(value) if value else None
  if unit.kind == 'generic':
    return _encode_generic(list(value) if isinstance(value, tuple) else value, raw, key)
  return _encode_list_unit(unit, value, raw if isinstance(raw, list) else [], key)


def _encode_list_unit(unit: Unit, value: Any, raw_list: list[Any], key: SymmetricKey) -> Any:
  """Encode a list unit, keeping each entry's unknown extras by matching entries on their content.

  URIs are matched by their decrypted URI, custom fields by name, history entries by password and date.

  Args:
    unit: The unit (``uris``, ``fields`` or ``history``).
    value: The new entries.
    raw_list: The current server JSON list.
    key: The item key.

  Returns:
    The JSON list.

  Raises:
    UnsafeWriteError: Unknown unit kind (internal error).
  """
  if unit.kind == 'uris':
    # Keep each URI's unknown extras by matching on the decrypted URI, not on the position.
    by_uri = {_decrypt_or_none(r.get(_find_key(r, 'uri')), key): r for r in raw_list if isinstance(r, dict)}
    out = []
    for u in value:
      base = copy.deepcopy(by_uri.get(u.uri, {}))
      base[_find_key(base, 'uri')] = _enc(u.uri, key)
      base[_find_key(base, 'uriChecksum')] = _enc(crypto.uri_checksum(u.uri), key) if u.uri is not None else None
      base[_find_key(base, 'match')] = int(u.match) if u.match is not None else None
      out.append(base)
    return out
  if unit.kind == 'fields':
    by_name = {_decrypt_or_none(r.get(_find_key(r, 'name')), key): r for r in raw_list if isinstance(r, dict)}
    out = []
    for f in value:
      base = copy.deepcopy(by_name.get(f.name, {}))
      base.update({_find_key(base, 'name'): _enc(f.name, key), _find_key(base, 'value'): _enc(f.value, key)})
      base[_find_key(base, 'type')] = int(f.type)
      base[_find_key(base, 'linkedId')] = f.linked_id
      out.append(base)
    return out
  if unit.kind == 'history':
    out = []
    for p in value:
      entry = {'password': _enc(p.password, key), 'lastUsedDate': format_date(p.last_used_date or datetime.now(UTC))}
      for r in raw_list:  # unchanged entries keep their ciphertext
        if (
          isinstance(r, dict)
          and _decrypt_or_none(r.get(_find_key(r, 'password')), key) == p.password
          and r.get(_find_key(r, 'lastUsedDate')) == entry['lastUsedDate']
        ):
          entry = copy.deepcopy(r)
          break
      out.append(entry)
    return out
  raise UnsafeWriteError(f'internal: unknown unit kind {unit.kind}')  # pragma: no cover


# ---------------------------------------------------------------- update


def with_dated_history(cipher: Cipher) -> Cipher:
  """Give undated password history entries the current time, so the upload matches what verification expects.

  Args:
    cipher: The item.

  Returns:
    The item, with every history entry dated.
  """
  if all(p.last_used_date for p in cipher.password_history):
    return cipher
  now = _now_ms()
  return dataclasses.replace(
    cipher, password_history=tuple(p if p.last_used_date else dataclasses.replace(p, last_used_date=now) for p in cipher.password_history)
  )


def _now_ms() -> datetime:
  """The current time, truncated to milliseconds (the server's precision).

  Returns:
    The UTC datetime.
  """
  now = datetime.now(UTC)
  return now.replace(microsecond=now.microsecond // 1000 * 1000)


def plan_update(edited: Cipher, current_raw: dict[str, Any], keys: UserKeys, user_id: str, *, strict: bool = False) -> dict[str, Any] | None:
  """Build the verified upload for an edited item on top of its current server version.

  Args:
    edited: The edited item (read from the server, then changed).
    current_raw: The item's current server JSON.
    keys: The unlocked keys.
    user_id: The logged-in user (sent as ``encryptedFor``).
    strict: Treat any server-side change since the read as a conflict.

  Returns:
    The request body, or None if nothing changed.

  Raises:
    ConflictError: A changed unit was also changed on the server (``strict``: anything changed).
    UnsafeWriteError: No ``raw`` (not read from the server), an attempt to change ``id``, ``type`` or
      ``organization_id``, a changed unit with parse issues, or failed verification.
  """
  if not edited.raw:
    raise UnsafeWriteError('update needs an item read from the server (use get_cipher() and dataclasses.replace())')
  original = decrypt_cipher(edited.raw, keys)
  current = decrypt_cipher(current_raw, keys)
  for attr, hint in (('id', ''), ('type', ''), ('organization_id', ' (use move_to_organization)')):
    if canon(getattr(edited, attr)) != canon(getattr(current, attr)) or canon(getattr(edited, attr)) != canon(getattr(original, attr)):
      raise UnsafeWriteError(f'{attr} cannot be changed by an update{hint}')
  type_key = TYPE_OBJECT_KEYS.get(current.type) if isinstance(current.type, CipherType) else None
  if type_key is not None and not isinstance(_get_path(current_raw, (type_key,)), dict):
    # The server hid the stored type data (see decrypt_cipher). Every update sends the whole type object and the
    # server stores it as sent, so any write would replace data this library has not seen.
    raise UnsafeWriteError(f"the server did not return the item's {type_key} data (it considers it invalid); refusing to overwrite it")
  if strict and JsonObject(edited.raw).get('revisionDate') != JsonObject(current_raw).get('revisionDate'):
    raise ConflictError('the item changed on the server since it was read (strict mode)')

  values: dict[str, Any] = {}
  units = {u.name: u for u in units_for(current)}
  for unit in units_for(edited):
    if unit.name not in units:
      raise UnsafeWriteError(f'{unit.name} is not part of this item type')
    mine, before, theirs = canon(unit.get(edited)), canon(unit.get(original)), canon(unit.get(current))
    if mine == before:
      continue
    if theirs not in (before, mine):
      raise ConflictError(f'{unit.name} was changed on the server since the item was read')
    if _unit_has_issue(unit, original) or _unit_has_issue(unit, current):
      raise UnsafeWriteError(f'{unit.name} contains data this library cannot interpret; refusing to overwrite it')
    values[unit.name] = unit.get(edited)
  if not values:
    return None

  if 'password_history' in values:  # entries need a date; set it explicitly so verification compares like with like
    now = _now_ms()
    values['password_history'] = tuple(p if p.last_used_date else dataclasses.replace(p, last_used_date=now) for p in values['password_history'])
  # Password history, as the web vault keeps it: the replaced password goes first (based on the server's list).
  if 'login.password' in values and 'password_history' not in values and current.login and current.login.password:
    now = _now_ms()
    values['password_history'] = (PasswordHistoryEntry(password=current.login.password, last_used_date=now), *current.password_history)[:PASSWORD_HISTORY_SIZE]
    values['login.password_revision_date'] = now

  key = cipher_key(JsonObject(current_raw), keys)
  body = copy.deepcopy(current_raw)
  for name, value in values.items():
    unit = units[name]
    encoded = _encode_unit(unit, value, current_raw, key)
    _set_path(body, unit.path, encoded)
    if name == 'login.uris':  # legacy single-URI field some clients still read
      _set_path(body, ('login', 'uri'), encoded[0][_find_key(encoded[0], 'uri')] if encoded else None)
  body[_find_key(body, 'encryptedFor')] = user_id
  revision = JsonObject(current_raw).get_str('revisionDate')
  if revision:
    body['lastKnownRevisionDate'] = revision
  for response_only in RESPONSE_ONLY:
    for k in [k for k in body if k.lower() == response_only.lower()]:
      del body[k]

  verify_payload(body, keys, current, values, units)
  return body


def verify_payload(body: dict[str, Any], keys: UserKeys, base: Cipher, changes: dict[str, Any], units: dict[str, Unit]) -> None:
  """Decrypt an update payload again and compare every unit with the expected value.

  Args:
    body: The request body.
    keys: The unlocked keys.
    base: The current server version.
    changes: The new values of the changed units, by unit name.
    units: All units of the item, by name.

  Raises:
    UnsafeWriteError: The payload does not decrypt, has new issues, or a unit differs from what is expected.
  """
  try:
    check = decrypt_cipher({**body, 'id': base.id or 'verify'}, keys)
  except CryptoError as e:
    raise UnsafeWriteError(f'payload verification failed: {e}') from e
  new_issues = set(check.issues) - set(base.issues)
  if new_issues:
    raise UnsafeWriteError(f'payload verification failed: {sorted(new_issues)}')
  for name, unit in units.items():
    expected = changes.get(name, unit.get(base)) if name in changes else unit.get(base)
    if canon(unit.get(check)) != canon(expected):
      raise UnsafeWriteError(f'payload verification failed for {name}')


def verify_new(body: dict[str, Any], keys: UserKeys, intended: Cipher) -> None:
  """Verify a create or move-to-organization payload against the intended item.

  Args:
    body: The request body.
    keys: The unlocked keys (including the target organization's key).
    intended: The item as it should be stored.

  Raises:
    UnsafeWriteError: The payload does not decrypt, has issues, or a unit differs.
  """
  try:
    check = decrypt_cipher({**body, 'id': intended.id or 'verify'}, keys)
  except CryptoError as e:
    raise UnsafeWriteError(f'payload verification failed: {e}') from e
  if check.issues:
    raise UnsafeWriteError(f'payload verification failed: {list(check.issues)}')
  expected = dataclasses.replace(intended, name=intended.name or '')
  for unit in units_for(expected):
    if canon(unit.get(check)) != canon(unit.get(expected)):
      raise UnsafeWriteError(f'payload verification failed for {unit.name}')


def verified_encrypt(text: str, key: SymmetricKey) -> str:
  """Encrypt text and decrypt it again before it is sent.

  Args:
    text: The plaintext.
    key: The key.

  Returns:
    The encrypted string.

  Raises:
    UnsafeWriteError: The round trip failed.
  """
  encrypted = str(crypto.encrypt(text, key))
  if crypto.decrypt_str(encrypted, key) != text:  # pragma: no cover - defensive
    raise UnsafeWriteError('encryption self-check failed')
  return encrypted


def verify_attachment(request: dict[str, Any], encrypted: bytes, data: bytes, file_name: str, item_key: SymmetricKey) -> None:
  """Check that the attachment key, file name and content decrypt back before anything is uploaded.

  Args:
    request: The attachment request (wrapped key and encrypted file name).
    encrypted: The encrypted file content.
    data: The original file content.
    file_name: The original file name.
    item_key: The item key that wraps the attachment key.

  Raises:
    UnsafeWriteError: Any part does not round-trip.
  """
  try:
    attachment_key = SymmetricKey.from_bytes(crypto.decrypt(request['key'], item_key))
    ok = crypto.decrypt_str(request['fileName'], item_key) == file_name and crypto.decrypt_buffer(encrypted, attachment_key) == data
  except CryptoError as e:
    raise UnsafeWriteError(f'attachment verification failed: {e}') from e
  if not ok:
    raise UnsafeWriteError('attachment verification failed')
