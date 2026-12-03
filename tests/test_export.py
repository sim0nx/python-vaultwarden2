# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""JSON export and passkey round-trip tests (no server)."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime

from vaultwarden2 import _core, _encode, crypto
from vaultwarden2.crypto import SymmetricKey
from vaultwarden2.export import to_export_dict, to_export_json
from vaultwarden2.models import (
  Card,
  Cipher,
  CipherType,
  Collection,
  Folder,
  Login,
  LoginUri,
  OrganizationExport,
  PasswordHistoryEntry,
  Profile,
  Vault,
)

T0 = datetime(2026, 1, 1, tzinfo=UTC)
KEYS = _core.UserKeys(user_key=SymmetricKey.generate())


def test_personal_export_shape() -> None:
  login = Cipher(
    id='l1',
    type=CipherType.LOGIN,
    name='Login',
    folder_id='f1',
    login=Login(username='u', password='p', uris=(LoginUri(uri='https://x', match=3),), fido2_credentials=({'credentialId': 'c', 'counter': '0'},)),
    password_history=(PasswordHistoryEntry(password='old', last_used_date=T0),),
    revision_date=T0,
  )
  vault = Vault(
    profile=Profile(id='u', email='a@b.c'),
    folders=(Folder(id='f1', name='Work'),),
    ciphers=(
      login,
      Cipher(id='o1', type=CipherType.SECURE_NOTE, name='Org note', organization_id='org'),
      Cipher(id='t1', type=CipherType.SECURE_NOTE, name='Trashed', deleted_date=T0),
      Cipher(id='a1', type=CipherType.SECURE_NOTE, name='Archived', archived_date=T0),
      Cipher(id='b1', type=CipherType.BANK_ACCOUNT, name='Bank', data={'bankAccount': {'iban': 'DE00'}}),
    ),
  )
  out = json.loads(to_export_json(vault))
  assert out['encrypted'] is False
  assert out['folders'] == [{'id': 'f1', 'name': 'Work'}]
  assert [i['name'] for i in out['items']] == ['Login', 'Archived', 'Bank']  # org + trashed items excluded
  assert out['items'][1]['archivedDate'] == '2026-01-01T00:00:00.000Z'  # as in the web vault export (bitwarden/clients cipher.export.ts)
  assert out['items'][0]['archivedDate'] is None
  item = out['items'][0]
  assert item['login'] == {
    'fido2Credentials': [{'credentialId': 'c', 'counter': '0'}],
    'uris': [{'match': 3, 'uri': 'https://x'}],
    'username': 'u',
    'password': 'p',
    'totp': None,
  }
  assert item['passwordHistory'] == [{'lastUsedDate': '2026-01-01T00:00:00.000Z', 'password': 'old'}]
  assert item['collectionIds'] is None
  assert out['items'][2]['bankAccount'] == {'iban': 'DE00'}


def test_org_export_shape() -> None:
  export = OrganizationExport(
    organization_id='org',
    collections=(Collection(id='c1', organization_id='org', name='Ops'),),
    ciphers=(Cipher(id='x', type=CipherType.CARD, name='Card', organization_id='org', collection_ids=('c1',), card=Card(number='4111')),),
  )
  out = to_export_dict(export)
  assert out['collections'] == [{'id': 'c1', 'organizationId': 'org', 'name': 'Ops', 'externalId': None}]
  assert out['items'][0]['collectionIds'] == ['c1']
  assert out['items'][0]['card']['number'] == '4111'
  assert 'folders' not in out


def test_passkeys_decrypted_and_kept_on_update() -> None:
  def enc(text: str) -> str:
    return str(crypto.encrypt(text, KEYS.user_key))

  cred = {'credentialId': enc('cred-id'), 'keyValue': enc('secret'), 'counter': enc('3'), 'discoverable': enc('true')}
  raw = {'id': 'c', 'type': 1, 'name': enc('n'), 'revisionDate': '2026-01-01T00:00:00Z', 'login': {'password': enc('p'), 'fido2Credentials': [cred]}}
  cipher = _core.decrypt_cipher(raw, KEYS)
  assert cipher.login is not None
  assert cipher.login.fido2_credentials == ({'credentialId': 'cred-id', 'keyValue': 'secret', 'counter': '3', 'discoverable': 'true'},)

  body = _encode.encode_cipher(replace(cipher, name='renamed'), KEYS, 'u')
  assert body['login']['fido2Credentials'] == [cred]  # unchanged passkey: identical ciphertext

  bumped = replace(cipher.login, fido2_credentials=({**cipher.login.fido2_credentials[0], 'counter': '4'},))
  body = _encode.encode_cipher(replace(cipher, login=bumped), KEYS, 'u')
  sent = body['login']['fido2Credentials'][0]
  assert sent['keyValue'] == cred['keyValue']
  assert crypto.decrypt_str(sent['counter'], KEYS.user_key) == '4'
