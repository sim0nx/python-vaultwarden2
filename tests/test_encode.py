# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Encoding tests: models -> encrypted request JSON -> decrypted models again."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from vaultwarden2 import _core, _encode, crypto
from vaultwarden2.crypto import SymmetricKey
from vaultwarden2.errors import CryptoError
from vaultwarden2.models import (
  Attachment,
  Card,
  Cipher,
  CipherType,
  CustomField,
  FieldType,
  Identity,
  Login,
  LoginUri,
  PasswordHistoryEntry,
  SshKey,
  UriMatch,
)

KEYS = _core.UserKeys(user_key=SymmetricKey.generate())
T0 = datetime(2026, 1, 2, 3, 4, 5, 123000, tzinfo=UTC)


def _roundtrip(cipher: Cipher) -> Cipher:
  body = _encode.encode_cipher(cipher, KEYS, 'user-1')
  return _core.decrypt_cipher({**body, 'id': cipher.id or 'new'}, KEYS)


def test_format_date() -> None:
  assert _encode.format_date(T0) == '2026-01-02T03:04:05.123Z'
  assert _encode.format_date(datetime(2026, 1, 2, 3, 4, 5)) == '2026-01-02T03:04:05.000Z'  # noqa: DTZ001 - naive is treated as UTC


def test_login_roundtrip() -> None:
  login = Login(username='u', password='p', totp='otpauth://x', uris=(LoginUri(uri='https://a', match=UriMatch.EXACT), LoginUri(uri='https://b')))
  cipher = Cipher(
    type=CipherType.LOGIN,
    name='n',
    notes='notes',
    favorite=True,
    login=login,
    fields=(CustomField(name='f', value='v', type=FieldType.HIDDEN),),
    password_history=(PasswordHistoryEntry(password='old', last_used_date=T0),),
  )
  body = _encode.encode_cipher(cipher, KEYS, 'user-1')
  assert body['encryptedFor'] == 'user-1'
  assert crypto.decrypt_str(body['login']['uris'][0]['uriChecksum'], KEYS.user_key) == crypto.uri_checksum('https://a')
  assert 'lastKnownRevisionDate' not in body
  back = _roundtrip(cipher)
  assert (back.name, back.notes, back.favorite, back.login, back.fields, back.password_history) == (
    'n',
    'notes',
    True,
    login,
    cipher.fields,
    cipher.password_history,
  )


def test_other_types_roundtrip() -> None:
  card = Card(number='4111', code='123')
  identity = Identity(first_name='A', email='a@b.c')
  ssh = SshKey(private_key='-----BEGIN', public_key='ssh-ed25519 AAA')
  assert _roundtrip(Cipher(type=CipherType.CARD, name='c', card=card)).card == card
  assert _roundtrip(Cipher(type=CipherType.IDENTITY, name='i', identity=identity)).identity == identity
  assert _roundtrip(Cipher(type=CipherType.SSH_KEY, name='s', ssh_key=ssh)).ssh_key == ssh
  assert _roundtrip(Cipher(type=CipherType.SECURE_NOTE, name='n', notes='x', secure_note_type=0)).notes == 'x'


def _enc(text: str) -> str:
  return str(crypto.encrypt(text, KEYS.user_key))


def test_update_keeps_unknown_fields() -> None:
  raw = {
    'id': 'c1',
    'type': 1,
    'name': _enc('old'),
    'revisionDate': '2026-01-01T00:00:00.000000Z',
    'futureTopLevel': {'x': 1},
    'login': {'username': _enc('u'), 'fido2Credentials': [{'credentialId': _enc('cred')}], 'uris': [{'uri': _enc('https://a'), 'futureUriField': 7}]},
    'object': 'cipherDetails',
    'permissions': {'delete': True},
  }
  cipher = _core.decrypt_cipher(raw, KEYS)
  body = _encode.encode_cipher(replace(cipher, name='new'), KEYS, 'user-1')
  assert body['futureTopLevel'] == {'x': 1}
  assert body['login']['fido2Credentials'] == raw['login']['fido2Credentials']  # type: ignore[index]
  assert body['login']['uris'][0]['futureUriField'] == 7
  assert body['lastKnownRevisionDate'] == '2026-01-01T00:00:00.000000Z'
  assert 'object' not in body
  assert 'permissions' not in body
  assert crypto.decrypt_str(body['name'], KEYS.user_key) == 'new'


def test_unmodelled_type_keeps_ciphertext_of_unchanged_values() -> None:
  raw = {'id': 'b', 'type': 6, 'name': _enc('Bank'), 'bankAccount': {'iban': _enc('DE00'), 'bankName': _enc('B'), 'plain': 5}}
  cipher = _core.decrypt_cipher(raw, KEYS)
  changed = replace(cipher, data={'bankAccount': {**cipher.data['bankAccount'], 'bankName': 'New Bank', 'extra': 'added'}})
  body = _encode.encode_cipher(changed, KEYS, 'u')
  bank = body['bankAccount']
  assert bank['iban'] == raw['bankAccount']['iban']  # type: ignore[index]
  assert crypto.decrypt_str(bank['bankName'], KEYS.user_key) == 'New Bank'
  assert crypto.decrypt_str(bank['extra'], KEYS.user_key) == 'added'
  assert bank['plain'] == 5


def _login(password: str | None, history: tuple[PasswordHistoryEntry, ...] = ()) -> Cipher:
  return Cipher(id='x', type=CipherType.LOGIN, name='n', login=Login(password=password), password_history=history)


def test_password_history_added_on_change() -> None:
  current = _login('old', tuple(PasswordHistoryEntry(password=f'h{i}', last_used_date=T0) for i in range(5)))
  updated = _encode.with_password_history(replace(current, login=Login(password='new')), current, now=T0)
  assert [p.password for p in updated.password_history] == ['old', 'h0', 'h1', 'h2', 'h3']
  assert updated.login is not None
  assert updated.login.password_revision_date == T0


def test_password_history_untouched_when_unchanged_or_caller_managed() -> None:
  current = _login('old')
  assert _encode.with_password_history(replace(current, name='renamed'), current) == replace(current, name='renamed')
  own = replace(current, login=Login(password='new'), password_history=(PasswordHistoryEntry(password='mine', last_used_date=T0),))
  assert _encode.with_password_history(own, current) == own
  assert _encode.with_password_history(_login('first'), _login(None)).password_history == ()


def test_attachment_buffer_roundtrip() -> None:
  key = SymmetricKey.generate()
  data = bytes(range(256)) * 10
  buffer = crypto.encrypt_buffer(data, key)
  assert buffer[0] == 2
  assert crypto.decrypt_buffer(buffer, key) == data


def test_share_reencrypts_everything_with_org_key() -> None:
  org_key = SymmetricKey.generate()
  keys = _core.UserKeys(user_key=SymmetricKey.generate(), org_keys={'org1': org_key})
  item_key = SymmetricKey.generate()
  attachment_key = SymmetricKey.generate()

  def enc(text: str | bytes, key: SymmetricKey) -> str:
    return str(crypto.encrypt(text, key))

  raw = {
    'id': 'c1',
    'type': 1,
    'key': enc(item_key.to_bytes(), keys.user_key),
    'name': enc('Mine', item_key),
    'login': {'password': enc('pw', item_key), 'fido2Credentials': [{'keyValue': enc('passkey-secret', item_key), 'counter': '0'}]},
    'attachments': [{'id': 'a1', 'fileName': enc('f.txt', item_key), 'key': enc(attachment_key.to_bytes(), item_key), 'size': '10'}],
  }
  cipher = _core.decrypt_cipher(raw, keys)
  body = _encode.encode_share(cipher, keys, 'u1', 'org1')

  assert body['organizationId'] == 'org1'
  assert 'key' not in body  # per-item key dropped, everything under the org key now
  assert crypto.decrypt_str(body['name'], org_key) == 'Mine'
  assert crypto.decrypt_str(body['login']['password'], org_key) == 'pw'
  assert crypto.decrypt_str(body['login']['fido2Credentials'][0]['keyValue'], org_key) == 'passkey-secret'
  assert body['login']['fido2Credentials'][0]['counter'] == '0'
  assert crypto.decrypt_str(body['attachments2']['a1']['fileName'], org_key) == 'f.txt'
  assert crypto.decrypt(body['attachments2']['a1']['key'], org_key) == attachment_key.to_bytes()


def test_share_rejects_legacy_attachment_and_unknown_org() -> None:
  keys = _core.UserKeys(user_key=SymmetricKey.generate(), org_keys={'org1': SymmetricKey.generate()})
  legacy = Cipher(id='c', type=CipherType.SECURE_NOTE, name='n', attachments=(Attachment(id='a', file_name='f'),))
  with pytest.raises(CryptoError, match='legacy'):
    _encode.encode_share(legacy, keys, 'u', 'org1')
  with pytest.raises(CryptoError, match='organization'):
    _encode.encode_share(Cipher(id='c', type=CipherType.SECURE_NOTE, name='n'), keys, 'u', 'other')
