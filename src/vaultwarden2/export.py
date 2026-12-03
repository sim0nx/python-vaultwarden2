# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Unencrypted JSON export in the web vault's format ("Bitwarden JSON"), importable by the web vault and the official apps.

The output contains every secret in plain text. Store it accordingly.
Attachments are not part of the format and are not exported.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from vaultwarden2._core import IDENTITY_FIELDS
from vaultwarden2._encode import format_date
from vaultwarden2.models import Cipher, CipherType, OrganizationExport, Vault

if TYPE_CHECKING:
  from datetime import datetime


def _date(value: datetime | None) -> str | None:
  """Format a timestamp as in web vault exports.

  Args:
    value: The timestamp, or None.

  Returns:
    The ISO-8601 UTC string with milliseconds, or None.
  """
  return format_date(value) if value else None


def _item(cipher: Cipher, *, include_collections: bool) -> dict[str, Any]:
  """One item in the export format.

  Args:
    cipher: The decrypted item.
    include_collections: Write ``collectionIds`` (organization exports).

  Returns:
    The item as export dict.
  """
  item: dict[str, Any] = {
    'passwordHistory': [{'lastUsedDate': _date(p.last_used_date), 'password': p.password} for p in cipher.password_history] or None,
    'revisionDate': _date(cipher.revision_date),
    'creationDate': _date(cipher.creation_date),
    'deletedDate': _date(cipher.deleted_date),
    'archivedDate': _date(cipher.archived_date),
    'id': cipher.id,
    'organizationId': cipher.organization_id,
    'folderId': cipher.folder_id,
    'type': int(cipher.type),
    'reprompt': int(cipher.reprompt),
    'name': cipher.name,
    'notes': cipher.notes,
    'favorite': cipher.favorite,
    'fields': [{'name': f.name, 'value': f.value, 'type': int(f.type), 'linkedId': f.linked_id} for f in cipher.fields] or None,
    'collectionIds': list(cipher.collection_ids) if include_collections else None,
  }
  if cipher.type == CipherType.LOGIN and cipher.login is not None:
    login = cipher.login
    item['login'] = {
      'fido2Credentials': list(login.fido2_credentials),
      'uris': [{'match': int(u.match) if u.match is not None else None, 'uri': u.uri} for u in login.uris],
      'username': login.username,
      'password': login.password,
      'totp': login.totp,
    }
  elif cipher.type == CipherType.SECURE_NOTE:
    item['secureNote'] = {'type': cipher.secure_note_type or 0}
  elif cipher.type == CipherType.CARD and cipher.card is not None:
    c = cipher.card
    item['card'] = {
      'cardholderName': c.cardholder_name,
      'brand': c.brand,
      'number': c.number,
      'expMonth': c.exp_month,
      'expYear': c.exp_year,
      'code': c.code,
    }
  elif cipher.type == CipherType.IDENTITY and cipher.identity is not None:
    item['identity'] = {json_key: getattr(cipher.identity, attr) for attr, json_key in IDENTITY_FIELDS.items()}
  elif cipher.type == CipherType.SSH_KEY and cipher.ssh_key is not None:
    k = cipher.ssh_key
    item['sshKey'] = {'privateKey': k.private_key, 'publicKey': k.public_key, 'keyFingerprint': k.key_fingerprint}
  else:
    item.update(cipher.data)
  return item


def to_export_dict(source: Vault | OrganizationExport) -> dict[str, Any]:
  """Build the export structure.

  A [Vault][vaultwarden2.models.Vault] gives a personal export (folders and personal items, as the web vault does:
  organization items are left out); an [OrganizationExport][vaultwarden2.models.OrganizationExport] gives an
  organization export (collections and items). Items in the trash are skipped, like in the official clients.

  Args:
    source: The decrypted vault or organization export.

  Returns:
    The export as dict, ready for ``json.dumps``.
  """
  if isinstance(source, OrganizationExport):
    return {
      'encrypted': False,
      'collections': [{'id': c.id, 'organizationId': c.organization_id, 'name': c.name, 'externalId': c.external_id} for c in source.collections],
      'items': [_item(c, include_collections=True) for c in source.ciphers if not c.is_deleted],
    }
  return {
    'encrypted': False,
    'folders': [{'id': f.id, 'name': f.name} for f in source.folders],
    'items': [_item(c, include_collections=False) for c in source.ciphers if not c.organization_id and not c.is_deleted],
  }


def to_export_json(source: Vault | OrganizationExport, *, indent: int | None = 2) -> str:
  """The export as JSON text (see ``to_export_dict``).

  The result contains every secret in plain text. Store it accordingly.

  Args:
    source: The decrypted vault or organization export.
    indent: JSON indentation; None for the most compact output.

  Returns:
    The JSON text.
  """
  return json.dumps(to_export_dict(source), indent=indent, ensure_ascii=False)
