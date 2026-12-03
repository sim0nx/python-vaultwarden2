# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Sans-IO core tests: response parsing and vault decryption with synthetic data."""

from __future__ import annotations

import base64
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization

from vaultwarden2 import _core, crypto
from vaultwarden2._json import JsonObject
from vaultwarden2.crypto import KdfParams, KdfType, SymmetricKey
from vaultwarden2.errors import ApiError, AuthenticationError, CryptoError, RateLimitError, TwoFactorRequiredError, VaultwardenDataWarning
from vaultwarden2.models import CipherType, OrganizationUserType


def test_parse_token_response_ok() -> None:
  token = _core.parse_token_response(200, {'access_token': 'a', 'refresh_token': 'r', 'expires_in': 7200, 'Key': 'k'})
  assert (token.access_token, token.refresh_token, token.expires_in) == ('a', 'r', 7200.0)
  assert token.data.get_str('key') == 'k'


def test_parse_token_response_two_factor() -> None:
  body = {'error': 'invalid_grant', 'error_description': 'Two factor required.', 'TwoFactorProviders': ['0', '1'], 'TwoFactorProviders2': {}}
  with pytest.raises(TwoFactorRequiredError) as exc:
    _core.parse_token_response(400, body)
  assert exc.value.providers == [0, 1]


def test_parse_token_response_wrong_password() -> None:
  body = {
    'error': 'invalid_grant',
    'error_description': 'Username or password is incorrect. Try again',
    'ErrorModel': {'Message': 'Username or password is incorrect. Try again'},
  }
  with pytest.raises(AuthenticationError, match='incorrect'):
    _core.parse_token_response(400, body)


def test_parse_token_response_rate_limited() -> None:
  with pytest.raises(RateLimitError):
    _core.parse_token_response(429, {'message': 'Too many login requests'})


def test_raise_for_status() -> None:
  _core.raise_for_status(204, None)
  with pytest.raises(ApiError) as exc:
    _core.raise_for_status(404, {'message': 'Cipher not found'})
  assert exc.value.status_code == 404
  assert exc.value.message == 'Cipher not found'
  with pytest.raises(AuthenticationError):
    _core.raise_for_status(401, None)


@pytest.mark.parametrize(
  'body',
  [
    {'kdf': 1, 'kdfIterations': 3, 'kdfMemory': 64, 'kdfParallelism': 4},
    {'Kdf': 1, 'KdfIterations': 3, 'KdfMemory': 64, 'KdfParallelism': 4},
    {'Kdf': {'KdfType': 1, 'Iterations': 3, 'Memory': 64, 'Parallelism': 4}},
  ],
)
def test_parse_kdf_variants(body: dict[str, Any]) -> None:
  assert _core.parse_kdf(JsonObject(body)) == KdfParams(type=KdfType.ARGON2ID, iterations=3, memory=64, parallelism=4)


def test_kdf_and_salt_from_token() -> None:
  data = JsonObject({'UserDecryptionOptions': {'MasterPasswordUnlock': {'Kdf': {'KdfType': 0, 'Iterations': 600000}, 'Salt': 'a@b.c'}}})
  assert _core.kdf_and_salt_from_token(data) == (KdfParams.pbkdf2(600000), 'a@b.c')
  assert _core.kdf_and_salt_from_token(JsonObject({})) is None


def test_unlock_wrong_master_key() -> None:
  protected = str(crypto.encrypt(SymmetricKey.generate().to_bytes(), SymmetricKey.stretch(b'\x01' * 32)))
  with pytest.raises(AuthenticationError):
    _core.unlock(b'\x02' * 32, protected, None)


def test_json_object_is_lenient() -> None:
  obj = JsonObject({'Name': 'x', 'count': '5', 'flag': 'yes', 'when': 'not a date', 'items': [1, {'a': 1}]})
  assert obj.get_str('name') == 'x'
  assert obj.get_int('COUNT') == 5
  assert obj.get_bool('flag') is False
  assert obj.get_datetime('when') is None
  assert [o.get_int('a') for o in obj.objs('items')] == [1]
  assert JsonObject(None).get('x') is None


# ---------------------------------------------------------------- vault decryption


class World:
  """A user with an org membership and some encrypted items, built with our own crypto."""

  def __init__(self) -> None:
    self.user_key = SymmetricKey.generate()
    public_b64, encrypted_private = crypto.generate_key_pair(self.user_key)
    self.keys = _core.UserKeys(user_key=self.user_key, private_key=crypto.load_private_key(encrypted_private, self.user_key))
    public = serialization.load_der_public_key(base64.b64decode(public_b64))
    self.org_key = SymmetricKey.generate()
    self.org_key_shared = str(crypto.rsa_encrypt(self.org_key.to_bytes(), public))  # type: ignore[arg-type]

  def enc(self, text: str, key: SymmetricKey | None = None) -> str:
    return str(crypto.encrypt(text, key or self.user_key))


def _sync_body(w: World) -> dict[str, Any]:
  item_key = SymmetricKey.generate()
  return {
    'profile': {
      'id': 'u1',
      'email': 'a@b.c',
      'organizations': [{'id': 'o1', 'name': 'Org', 'key': w.org_key_shared, 'type': 2, 'status': 2, 'enabled': True}],
    },
    'folders': [{'id': 'f1', 'name': w.enc('Folder')}],
    'collections': [{'id': 'c1', 'organizationId': 'o1', 'name': w.enc('Coll', w.org_key), 'readOnly': True}],
    'ciphers': [
      # personal login with its own item key, PascalCase keys from an older server
      {
        'Id': 'p1',
        'Type': 1,
        'Key': str(crypto.encrypt(item_key.to_bytes(), w.user_key)),
        'Name': w.enc('Item', item_key),
        'Login': {'Username': w.enc('bob', item_key), 'Uris': [{'Uri': w.enc('https://x', item_key), 'Match': 99}]},
        'Fields': [{'Name': w.enc('f', item_key), 'Value': w.enc('v', item_key), 'Type': 0}],
      },
      # org secure note
      {'id': 'o-note', 'type': 2, 'organizationId': 'o1', 'name': w.enc('Note', w.org_key), 'notes': w.enc('body', w.org_key), 'secureNote': {'type': 0}},
      # type without a dedicated model
      {'id': 'bank', 'type': 6, 'name': w.enc('Bank'), 'bankAccount': {'iban': w.enc('DE00'), 'bankName': w.enc('B')}, 'permissions': {'delete': True}},
      # broken item: encrypted with an unknown key
      {'id': 'broken', 'type': 2, 'name': str(crypto.encrypt('x', SymmetricKey.generate()))},
    ],
  }


def test_decrypt_vault() -> None:
  w = World()
  with pytest.warns(VaultwardenDataWarning, match='could not be decrypted'):
    vault = _core.decrypt_vault(_sync_body(w), w.keys)

  assert vault.profile.email == 'a@b.c'
  assert vault.undecryptable == ('broken',)
  assert vault.folders[0].name == 'Folder'
  assert vault.collections[0].name == 'Coll'
  assert vault.collections[0].read_only
  assert vault.organizations[0].type == OrganizationUserType.USER
  by_id = {c.id: c for c in vault.ciphers}

  item = by_id['p1']
  assert item.name == 'Item'
  assert item.login is not None
  assert item.login.username == 'bob'
  assert item.login.uris[0].uri == 'https://x'
  assert item.login.uris[0].match == 99  # unknown enum value kept as int
  assert item.fields[0].value == 'v'
  assert item.raw['Id'] == 'p1'

  note = by_id['o-note']
  assert (note.type, note.name, note.notes, note.secure_note_type) == (CipherType.SECURE_NOTE, 'Note', 'body', 0)

  bank = by_id['bank']
  assert bank.type == CipherType.BANK_ACCOUNT
  assert bank.data == {'bankAccount': {'iban': 'DE00', 'bankName': 'B'}}


def test_cipher_for_unknown_org_fails() -> None:
  w = World()
  with pytest.raises(CryptoError, match='organization'):
    _core.decrypt_cipher({'id': 'x', 'type': 2, 'organizationId': 'nope', 'name': w.enc('n')}, w.keys)


def test_models_repr_hides_raw() -> None:
  w = World()
  with pytest.warns(VaultwardenDataWarning, match='could not be decrypted'):
    vault = _core.decrypt_vault(_sync_body(w), w.keys)
  assert 'raw' not in repr(vault.folders[0])


@pytest.mark.parametrize(
  ('kdf', 'ok'),
  [
    (KdfParams.pbkdf2(600_000), True),
    (KdfParams.pbkdf2(2_000_000), True),
    (KdfParams.pbkdf2(99_999), False),  # vaultwarden refuses
    (KdfParams.pbkdf2(2_000_001), False),  # this library could not log in again
    (KdfParams.argon2id(), True),
    (KdfParams.argon2id(iterations=2, memory=16, parallelism=1), True),
    (KdfParams.argon2id(iterations=1), False),  # below the official apps' login minimum
    (KdfParams.argon2id(memory=15), False),
    (KdfParams.argon2id(memory=1025), False),
    (KdfParams.argon2id(parallelism=17), False),
    (KdfParams.argon2id(iterations=11), False),
  ],
)
def test_validate_kdf(kdf: KdfParams, *, ok: bool) -> None:
  if ok:
    _core.validate_kdf(kdf)
  else:
    with pytest.raises(CryptoError):
      _core.validate_kdf(kdf)


def test_master_password_data_rewraps_same_user_key() -> None:
  user_key = SymmetricKey.generate()
  kdf = KdfParams.pbkdf2(100_000)
  data = _core.master_password_data(' New@Example.org ', 'pw', kdf, user_key)
  auth, unlock = data['authenticationData'], data['unlockData']
  assert auth['salt'] == unlock['salt'] == 'new@example.org'
  assert auth['kdf'] == unlock['kdf'] == {'kdf': 0, 'kdfIterations': 100_000, 'kdfMemory': None, 'kdfParallelism': None}
  master_key = crypto.make_master_key('pw', 'new@example.org', kdf)
  assert auth['masterPasswordAuthenticationHash'] == crypto.master_password_hash(master_key, 'pw')
  assert crypto.decrypt_user_key(unlock['masterKeyWrappedUserKey'], master_key) == user_key


def test_argon2id_defaults_match_official_apps() -> None:
  # bitwarden/sdk-internal crates/bitwarden-crypto/src/keys/kdf.rs: default_argon2_* = 6 / 32 MiB / 4
  assert KdfParams.argon2id() == KdfParams(type=KdfType.ARGON2ID, iterations=6, memory=32, parallelism=4)
  assert KdfParams.pbkdf2() == KdfParams(type=KdfType.PBKDF2_SHA256, iterations=600_000)


def test_register_payload_refuses_unusable_kdf() -> None:
  with pytest.raises(CryptoError):
    _core.register_payload('a@b.c', 'pw', KdfParams.argon2id(iterations=1), 'token')
