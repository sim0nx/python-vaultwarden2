# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Network-free encoding of models into encrypted request bodies.

Updates start from the item's original server JSON (``raw``) and overwrite only what this library models, so
fields it does not know about (passkeys, new item types, future additions) survive.
"""

from __future__ import annotations

import copy
import dataclasses
import re
from dataclasses import replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from vaultwarden2 import crypto
from vaultwarden2._core import IDENTITY_FIELDS
from vaultwarden2._json import JsonObject
from vaultwarden2.crypto import SymmetricKey
from vaultwarden2.errors import CryptoError, UnsafeWriteError
from vaultwarden2.models import Card, Cipher, CipherType, Identity, Login, PasswordHistoryEntry, SshKey

if TYPE_CHECKING:
  from vaultwarden2._core import UserKeys

PASSWORD_HISTORY_SIZE = 5
"""Entries the web vault keeps in a login's password history."""


def format_date(value: datetime) -> str:
  """Format a timestamp as the official apps send it.

  Args:
    value: The timestamp; naive values are taken as UTC.

  Returns:
    ISO-8601 UTC with milliseconds, for example ``2026-01-02T03:04:05.123Z``.
  """
  if value.tzinfo is None:
    value = value.replace(tzinfo=UTC)
  return value.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'


def _enc(value: str | None, key: SymmetricKey) -> str | None:
  """Encrypt an optional string.

  Args:
    value: The plaintext, or None.
    key: The key.

  Returns:
    The encrypted string, or None.
  """
  return str(crypto.encrypt(value, key)) if value is not None else None


def _merge(raw: Any, values: dict[str, Any]) -> dict[str, Any]:
  """A copy of a JSON object with values set; existing keys are matched case-insensitively.

  Args:
    raw: The original object (anything else counts as empty).
    values: The values to set.

  Returns:
    The merged copy.
  """
  out: dict[str, Any] = copy.deepcopy(raw) if isinstance(raw, dict) else {}
  lower = {k.lower(): k for k in out}
  for key, value in values.items():
    out.pop(lower.get(key.lower(), key), None)
    out[key] = value
  return out


def _raw_sub(cipher: Cipher, name: str) -> Any:
  """A sub-object of an item's original JSON.

  Args:
    cipher: The item.
    name: The key, for example ``login``.

  Returns:
    The value, or None.
  """
  return JsonObject(cipher.raw).get(name)


def encode_login(login: Login, raw: Any, key: SymmetricKey) -> dict[str, Any]:
  """The encrypted ``login`` object. Passkeys keep their original ciphertext where unchanged.

  Args:
    login: The login data.
    raw: The original ``login`` JSON (unknown fields are kept).
    key: The item key.

  Returns:
    The JSON object.
  """
  raw_uris = JsonObject(raw).get('uris')
  raw_uris = raw_uris if isinstance(raw_uris, list) else []
  uris = []
  for i, u in enumerate(login.uris):
    raw_uri = raw_uris[i] if i < len(raw_uris) else None
    uris.append(
      _merge(
        raw_uri,
        {
          'uri': _enc(u.uri, key),
          'uriChecksum': _enc(crypto.uri_checksum(u.uri), key) if u.uri is not None else None,
          'match': int(u.match) if u.match is not None else None,
        },
      )
    )
  return _merge(
    raw,
    {
      'username': _enc(login.username, key),
      'password': _enc(login.password, key),
      'totp': _enc(login.totp, key),
      'uris': uris,
      'uri': uris[0]['uri'] if uris else None,
      'passwordRevisionDate': format_date(login.password_revision_date) if login.password_revision_date else None,
      'fido2Credentials': _encode_generic(list(login.fido2_credentials), JsonObject(raw).get('fido2Credentials'), key)
      if login.fido2_credentials or JsonObject(raw).get('fido2Credentials')
      else None,
    },
  )


def encode_card(card: Card, raw: Any, key: SymmetricKey) -> dict[str, Any]:
  """The encrypted ``card`` object.

  Args:
    card: The card data.
    raw: The original ``card`` JSON.
    key: The item key.

  Returns:
    The JSON object.
  """
  return _merge(
    raw,
    {
      'cardholderName': _enc(card.cardholder_name, key),
      'brand': _enc(card.brand, key),
      'number': _enc(card.number, key),
      'expMonth': _enc(card.exp_month, key),
      'expYear': _enc(card.exp_year, key),
      'code': _enc(card.code, key),
    },
  )


def encode_identity(identity: Identity, raw: Any, key: SymmetricKey) -> dict[str, Any]:
  """The encrypted ``identity`` object.

  Args:
    identity: The identity data.
    raw: The original ``identity`` JSON.
    key: The item key.

  Returns:
    The JSON object.
  """
  return _merge(raw, {json_key: _enc(getattr(identity, attr), key) for attr, json_key in IDENTITY_FIELDS.items()})


def encode_ssh_key(ssh_key: SshKey, raw: Any, key: SymmetricKey) -> dict[str, Any]:
  """The encrypted ``sshKey`` object.

  Args:
    ssh_key: The SSH key data.
    raw: The original ``sshKey`` JSON.
    key: The item key.

  Returns:
    The JSON object.
  """
  return _merge(
    raw,
    {
      'privateKey': _enc(ssh_key.private_key, key),
      'publicKey': _enc(ssh_key.public_key, key),
      'keyFingerprint': _enc(ssh_key.key_fingerprint, key),
    },
  )


def _encode_generic(value: Any, raw: Any, key: SymmetricKey) -> Any:
  """Re-encrypt decrypted data of an arbitrary structure (item types without a model, passkeys).

  Unchanged values keep their original ciphertext; changed values are encrypted if they were encrypted before (or
  are new strings); everything else is sent as it is.

  Args:
    value: The decrypted value.
    raw: The original JSON value at the same place.
    key: The item key.

  Returns:
    The JSON value to send.
  """
  if isinstance(value, dict):
    raw_dict = raw if isinstance(raw, dict) else {}
    return {k: _encode_generic(v, raw_dict.get(k), key) for k, v in value.items()}
  if isinstance(value, list):
    raw_list = raw if isinstance(raw, list) else []
    return [_encode_generic(v, raw_list[i] if i < len(raw_list) else None, key) for i, v in enumerate(value)]
  if isinstance(value, str):
    if crypto.is_enc_string(raw):
      try:
        if crypto.decrypt_str(raw, key) == value:
          return raw
      except CryptoError:
        pass
      return str(crypto.encrypt(value, key))
    return str(crypto.encrypt(value, key)) if raw is None else value
  return value


def _rekey(value: Any, old: SymmetricKey, new: SymmetricKey) -> Any:
  """Re-encrypt every encrypted string that decrypts with ``old`` (but not ``new``) under ``new``.

  Args:
    value: A JSON value.
    old: The previous key.
    new: The new key.

  Returns:
    The value with every encrypted string under ``new``.

  Raises:
    UnsafeWriteError: An encrypted string decrypts with neither key, or uses a format that cannot be
      re-encrypted.
  """
  if isinstance(value, dict):
    return {k: _rekey(v, old, new) for k, v in value.items()}
  if isinstance(value, list):
    return [_rekey(v, old, new) for v in value]
  if crypto.is_enc_string(value):
    try:
      crypto.decrypt(value, new)
    except CryptoError:
      try:
        return str(crypto.encrypt(crypto.decrypt(value, old), new))
      except CryptoError as e:
        raise UnsafeWriteError('item holds encrypted data that cannot be re-encrypted for the organization; not moving it') from e
    return value
  if isinstance(value, str) and _OTHER_ENC.match(value):
    raise UnsafeWriteError('item holds encrypted data in a format this library cannot re-encrypt; not moving it')
  return value


_OTHER_ENC = re.compile(r'^[3-9]\.[A-Za-z0-9+/=_-]{8,}')


def _key_for(cipher: Cipher, keys: UserKeys) -> SymmetricKey:
  """The key an item is encrypted with: its item key if ``raw`` has one, else the owner's key.

  Args:
    cipher: The item.
    keys: The unlocked keys.

  Returns:
    The key.

  Raises:
    CryptoError: The organization key is missing.
  """
  org_id = cipher.organization_id
  if org_id and org_id not in keys.org_keys:
    raise CryptoError(f'no key for organization {org_id}')
  base = keys.org_keys[org_id] if org_id else keys.user_key
  item_key = JsonObject(cipher.raw).get_str('key')
  return SymmetricKey.from_bytes(crypto.decrypt(item_key, base)) if item_key else base


def encode_share(cipher: Cipher, keys: UserKeys, user_id: str, organization_id: str) -> dict[str, Any]:
  """Body for moving a personal item into an organization (``cipher`` part of the share request).

  Everything is re-encrypted with the organization key: modelled fields, the attachment keys
  (``attachments2``) and any other ciphertext in ``raw`` (passkeys, unmodelled types). An item key is dropped.

  Args:
    cipher: The personal item.
    keys: The unlocked keys, including the organization key.
    user_id: The logged-in user.
    organization_id: The target organization.

  Returns:
    The ``cipher`` part of the request.

  Raises:
    CryptoError: The organization key is missing, or an attachment uses the legacy format without own key.
    UnsafeWriteError: The item has parse issues or holds ciphertext that cannot be re-encrypted.
  """
  if organization_id not in keys.org_keys:
    raise CryptoError(f'no key for organization {organization_id}')
  if cipher.issues:
    raise UnsafeWriteError('the item contains data this library cannot interpret; not moving it')
  old_key, org_key = _key_for(cipher, keys), keys.org_keys[organization_id]
  attachments2 = {}
  for attachment in cipher.attachments:
    if not attachment.key:
      raise CryptoError(f'attachment {attachment.id} uses the legacy format (no own key) and cannot be shared; re-upload it first')
    attachment_key = crypto.decrypt(attachment.key, old_key)
    attachments2[attachment.id] = {
      'fileName': str(crypto.encrypt(attachment.file_name or '', org_key)),
      'key': str(crypto.encrypt(attachment_key, org_key)),
    }
  raw = {k: _rekey(v, old_key, org_key) for k, v in cipher.raw.items() if k.lower() not in {'key', 'organizationid'}}
  body = encode_cipher(replace(cipher, organization_id=organization_id, raw=raw), keys, user_id)
  body['attachments2'] = attachments2
  return body


def new_item_key(cipher: Cipher, keys: UserKeys) -> str:
  """A fresh item key for a new item, wrapped with the owner's key (organization or user).

  Args:
    cipher: The new item.
    keys: The unlocked keys.

  Returns:
    The wrapped item key.
  """
  owner_key = _key_for(dataclasses.replace(cipher, raw={}), keys)
  return str(crypto.encrypt(SymmetricKey.generate().to_bytes(), owner_key))


def encode_cipher(cipher: Cipher, keys: UserKeys, user_id: str) -> dict[str, Any]:
  """The encrypted request body for creating or updating an item.

  Args:
    cipher: The item.
    keys: The unlocked keys.
    user_id: The logged-in user (sent as ``encryptedFor``).

  Returns:
    The request body.
  """
  key = _key_for(cipher, keys)
  values: dict[str, Any] = {
    'type': int(cipher.type),
    'name': _enc(cipher.name or '', key),
    'notes': _enc(cipher.notes, key),
    'folderId': cipher.folder_id,
    'organizationId': cipher.organization_id,
    'favorite': cipher.favorite,
    'reprompt': int(cipher.reprompt),
    'encryptedFor': user_id,
    'fields': [{'name': _enc(f.name, key), 'value': _enc(f.value, key), 'type': int(f.type), 'linkedId': f.linked_id} for f in cipher.fields],
    'passwordHistory': [
      {'password': _enc(p.password, key), 'lastUsedDate': format_date(p.last_used_date or datetime.now(UTC))} for p in cipher.password_history
    ],
  }
  if cipher.raw:
    revision = JsonObject(cipher.raw).get_str('revisionDate')
    if revision:
      values['lastKnownRevisionDate'] = revision
  if cipher.type == CipherType.LOGIN:
    values['login'] = encode_login(cipher.login or Login(), _raw_sub(cipher, 'login'), key)
  elif cipher.type == CipherType.SECURE_NOTE:
    values['secureNote'] = _merge(_raw_sub(cipher, 'secureNote'), {'type': cipher.secure_note_type or 0})
  elif cipher.type == CipherType.CARD:
    values['card'] = encode_card(cipher.card or Card(), _raw_sub(cipher, 'card'), key)
  elif cipher.type == CipherType.IDENTITY:
    values['identity'] = encode_identity(cipher.identity or Identity(), _raw_sub(cipher, 'identity'), key)
  elif cipher.type == CipherType.SSH_KEY:
    values['sshKey'] = encode_ssh_key(cipher.ssh_key or SshKey(), _raw_sub(cipher, 'sshKey'), key)
  else:
    for name, value in cipher.data.items():
      values[name] = _encode_generic(value, _raw_sub(cipher, name), key)
  body = _merge(cipher.raw, values)
  for response_only in ('object', 'attachments', 'permissions', 'edit', 'viewPassword', 'organizationUseTotp', 'collectionIds'):
    for k in [k for k in body if k.lower() == response_only.lower()]:
      del body[k]
  return body


def with_password_history(new: Cipher, current: Cipher, now: datetime | None = None) -> Cipher:
  """Apply the web vault's password history rule.

  If the login password changed and the caller did not touch the history, the previous password is prepended
  (keeping at most 5 entries) and the password revision date is set.

  Args:
    new: The edited item.
    current: The current server version.
    now: The timestamp for the new history entry; defaults to now.

  Returns:
    The item with the history applied.
  """
  if new.login is None or current.login is None:
    return new
  old_pw, new_pw = current.login.password, new.login.password
  if old_pw == new_pw or not old_pw or new.password_history != current.password_history:
    return new
  now = now or datetime.now(UTC)
  history = (PasswordHistoryEntry(password=old_pw, last_used_date=now), *new.password_history)[:PASSWORD_HISTORY_SIZE]
  return replace(new, login=replace(new.login, password_revision_date=now), password_history=history)


def encode_attachment_request(file_name: str, encrypted_size: int, attachment_key: SymmetricKey, item_key: SymmetricKey) -> dict[str, Any]:
  """Body for ``POST /api/ciphers/{id}/attachment/v2``.

  Args:
    file_name: The file name (encrypted with the item key).
    encrypted_size: Size of the encrypted file in bytes.
    attachment_key: The attachment's own key (wrapped with the item key).
    item_key: The item key.

  Returns:
    The request body.
  """
  return {
    'key': str(crypto.encrypt(attachment_key.to_bytes(), item_key)),
    'fileName': str(crypto.encrypt(file_name, item_key)),
    'fileSize': encrypted_size,
    'adminRequest': False,
  }
