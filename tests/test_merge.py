# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Never corrupt server data: three-way merge, issue handling and pre-upload verification (no server)."""

from __future__ import annotations

import copy
import logging
from dataclasses import replace
from typing import Any

import pytest

from vaultwarden2 import _core, _encode, _merge, crypto
from vaultwarden2._json import JsonObject
from vaultwarden2.crypto import SymmetricKey
from vaultwarden2.errors import ConflictError, UnsafeWriteError, VaultwardenDataWarning
from vaultwarden2.models import CustomField, FieldType, LoginUri, PasswordHistoryEntry

KEYS = _core.UserKeys(user_key=SymmetricKey.generate(), org_keys={'org': SymmetricKey.generate()})


def enc(text: str | bytes, key: SymmetricKey | None = None) -> str:
  return str(crypto.encrypt(text, key or KEYS.user_key))


def server_item(**overrides: Any) -> dict[str, Any]:
  item: dict[str, Any] = {
    'id': 'c1',
    'type': 1,
    'revisionDate': '2026-01-01T00:00:00.000000Z',
    'name': enc('Name'),
    'notes': enc('Notes'),
    'favorite': False,
    'reprompt': 0,
    'futureTopLevel': {'keep': [1, 2, 3]},
    'login': {
      'username': enc('alice'),
      'password': enc('p1'),
      'uris': [{'uri': enc('https://a'), 'match': None, 'futureA': 'A'}, {'uri': enc('https://b'), 'match': 3, 'futureB': 'B'}],
      'fido2Credentials': [{'credentialId': enc('cred'), 'keyValue': enc('passkey'), 'counter': enc('1')}],
      'futureLogin': True,
    },
    'fields': [{'name': enc('pin'), 'value': enc('1234'), 'type': 1, 'linkedId': None, 'futureField': 'F'}],
    'passwordHistory': [{'password': enc('p0'), 'lastUsedDate': '2025-01-01T00:00:00.000Z'}],
  }
  item.update(overrides)
  return item


def read(raw: dict[str, Any]) -> Any:
  return _core.decrypt_cipher(copy.deepcopy(raw), KEYS)


# ---------------------------------------------------------------- merge basics


def test_only_changed_units_are_reencrypted() -> None:
  raw = server_item()
  body = _merge.plan_update(replace(read(raw), notes='new notes'), raw, KEYS, 'u1')
  assert body is not None
  assert crypto.decrypt_str(body['notes'], KEYS.user_key) == 'new notes'
  for key in ('name', 'futureTopLevel', 'login', 'fields', 'passwordHistory'):
    assert body[key] == raw[key], key  # byte for byte
  assert body['lastKnownRevisionDate'] == raw['revisionDate']
  assert body['encryptedFor'] == 'u1'


def test_no_change_means_no_upload() -> None:
  raw = server_item()
  assert _merge.plan_update(read(raw), raw, KEYS, 'u1') is None


def test_uri_extras_follow_their_uri_not_their_position() -> None:
  raw = server_item()
  item = read(raw)
  body = _merge.plan_update(replace(item, login=replace(item.login, uris=(LoginUri(uri='https://b', match=3),))), raw, KEYS, 'u1')
  assert body is not None
  (only,) = body['login']['uris']
  assert only['futureB'] == 'B'
  assert 'futureA' not in only
  assert body['login']['futureLogin'] is True
  assert body['login']['fido2Credentials'] == raw['login']['fido2Credentials']


def test_field_extras_follow_their_name() -> None:
  raw = server_item()
  item = read(raw)
  fields = (CustomField(name='new', value='x', type=FieldType.TEXT), CustomField(name='pin', value='9999', type=FieldType.HIDDEN))
  body = _merge.plan_update(replace(item, fields=fields), raw, KEYS, 'u1')
  assert body is not None
  assert 'futureField' not in body['fields'][0]
  assert body['fields'][1]['futureField'] == 'F'


# ---------------------------------------------------------------- conflicts


def test_server_change_to_other_field_is_kept() -> None:
  read_version = server_item()
  item = read(read_version)
  current = server_item(name=enc('Renamed by someone else'), revisionDate='2026-01-02T00:00:00.000000Z')
  body = _merge.plan_update(replace(item, notes='mine'), current, KEYS, 'u1')
  assert body is not None
  assert body['name'] == current['name']
  assert crypto.decrypt_str(body['notes'], KEYS.user_key) == 'mine'
  assert body['lastKnownRevisionDate'] == current['revisionDate']


def test_same_field_changed_on_both_sides_conflicts() -> None:
  item = read(server_item())
  current = server_item(notes=enc('theirs'), revisionDate='2026-01-02T00:00:00.000000Z')
  with pytest.raises(ConflictError, match='notes'):
    _merge.plan_update(replace(item, notes='mine'), current, KEYS, 'u1')


def test_same_change_on_both_sides_is_not_a_conflict() -> None:
  item = read(server_item())
  current = server_item(notes=enc('same'), revisionDate='2026-01-02T00:00:00.000000Z')
  body = _merge.plan_update(replace(item, notes='same', name='mine'), current, KEYS, 'u1')
  assert body is not None


def test_strict_refuses_any_server_change() -> None:
  item = read(server_item())
  current = server_item(name=enc('other'), revisionDate='2026-01-02T00:00:00.000000Z')
  with pytest.raises(ConflictError, match='strict'):
    _merge.plan_update(replace(item, notes='mine'), current, KEYS, 'u1', strict=True)


@pytest.mark.parametrize(('attr', 'value'), [('id', 'other'), ('type', 2), ('organization_id', 'org')])
def test_identity_fields_cannot_change(attr: str, value: Any) -> None:
  raw = server_item()
  with pytest.raises(UnsafeWriteError, match=attr):
    _merge.plan_update(replace(read(raw), **{attr: value}), raw, KEYS, 'u1')


def test_update_needs_an_item_read_from_the_server() -> None:
  raw = server_item()
  with pytest.raises(UnsafeWriteError, match='read from the server'):
    _merge.plan_update(replace(read(raw), raw={}), raw, KEYS, 'u1')


# ---------------------------------------------------------------- uninterpretable data


def test_issues_are_recorded_logged_and_protected(caplog: pytest.LogCaptureFixture) -> None:
  raw = server_item(notes={'unexpected': 'shape'})
  with caplog.at_level(logging.WARNING, logger='vaultwarden2'):
    item = read(raw)
  assert item.issues == ('cipher c1.notes: expected an encrypted string, got dict',)
  assert 'cipher c1.notes' in caplog.text
  assert 'shape' not in caplog.text  # never log values

  body = _merge.plan_update(replace(item, name='renamed'), raw, KEYS, 'u1')
  assert body is not None
  assert body['notes'] == {'unexpected': 'shape'}  # untouched

  with pytest.raises(UnsafeWriteError, match='notes'):
    _merge.plan_update(replace(item, notes='overwrite'), raw, KEYS, 'u1')


def test_issue_in_list_protects_the_whole_list() -> None:
  raw = server_item()
  raw['login']['uris'].append('not an object')
  item = read(raw)
  assert any('login.uris[2]' in i for i in item.issues)
  with pytest.raises(UnsafeWriteError, match=r'login\.uris'):
    _merge.plan_update(replace(item, login=replace(item.login, uris=())), raw, KEYS, 'u1')
  assert _merge.plan_update(replace(item, login=replace(item.login, username='bob')), raw, KEYS, 'u1') is not None


def test_read_summary_warning() -> None:
  bad = server_item(id='c2', notes=42)
  with pytest.warns(VaultwardenDataWarning, match='1 item\\(s\\) have uninterpretable parts'):
    _core.decrypt_ciphers([server_item(), bad], KEYS)


# ---------------------------------------------------------------- password history


def test_password_change_moves_current_password_to_history() -> None:
  raw = server_item()
  item = read(raw)
  body = _merge.plan_update(replace(item, login=replace(item.login, password='p2')), raw, KEYS, 'u1')
  assert body is not None
  after = read({**body, 'id': 'c1'})
  assert after.login.password == 'p2'
  assert [p.password for p in after.password_history] == ['p1', 'p0']
  assert body['passwordHistory'][1] == raw['passwordHistory'][0]  # old entry kept byte for byte
  assert after.login.password_revision_date is not None


def test_caller_managed_history_is_respected() -> None:
  raw = server_item()
  item = read(raw)
  history = (PasswordHistoryEntry(password='custom', last_used_date=None),)
  body = _merge.plan_update(replace(item, login=replace(item.login, password='p2'), password_history=history), raw, KEYS, 'u1')
  assert body is not None
  assert [p.password for p in read({**body, 'id': 'c1'}).password_history] == ['custom']


# ---------------------------------------------------------------- verification


def test_verification_catches_a_faulty_encoder(monkeypatch: pytest.MonkeyPatch) -> None:
  raw = server_item()
  monkeypatch.setattr(_merge, '_enc', lambda value, key: str(crypto.encrypt('corrupted', key)) if value is not None else None)
  with pytest.raises(UnsafeWriteError, match='verification failed for name'):
    _merge.plan_update(replace(read(raw), name='intended'), raw, KEYS, 'u1')


def test_verify_new_detects_mismatch() -> None:
  item = read(server_item())
  body = _encode.encode_cipher(item, KEYS, 'u1')
  _merge.verify_new(body, KEYS, item)
  body['notes'] = enc('tampered')
  with pytest.raises(UnsafeWriteError, match='notes'):
    _merge.verify_new(body, KEYS, item)


# ---------------------------------------------------------------- moving into an organization


def test_share_refuses_data_it_cannot_reencrypt() -> None:
  foreign = enc('secret', SymmetricKey.generate())
  item = read(server_item(futureTopLevel={'secret': foreign}))
  with pytest.raises(UnsafeWriteError, match='cannot be re-encrypted'):
    _encode.encode_share(item, KEYS, 'u1', 'org')
  cose = read(server_item(futureTopLevel={'v2': '7.' + 'A' * 40}))
  with pytest.raises(UnsafeWriteError, match='format'):
    _encode.encode_share(cose, KEYS, 'u1', 'org')


def test_share_payload_verifies() -> None:
  item = read(server_item())
  body = _encode.encode_share(item, KEYS, 'u1', 'org')
  _merge.verify_new(body, KEYS, replace(item, organization_id='org'))
  assert body['futureTopLevel'] == {'keep': [1, 2, 3]}


# ---------------------------------------------------------------- parser


def test_json_object_issue_paths() -> None:
  obj = JsonObject({'a': 1, 'b': [1, {'c': 'x'}], 'd': True}, path='root')
  assert obj.get_str('a') is None
  assert [o.get_str('c') for o in obj.objs('b')] == ['x']
  assert obj.get_int('d') is None
  assert obj.issues == ['root.a: expected a string, got int', 'root.b[0]: expected an object, got int', 'root.d: expected an integer, got bool']
