# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for the security review findings (2026-11-28)."""

from __future__ import annotations

import warnings

import pytest

from vaultwarden2 import _core, crypto
from vaultwarden2._json import JsonObject
from vaultwarden2.crypto import EncString, EncStringType, KdfParams, SymmetricKey
from vaultwarden2.errors import CryptoError, InsecureTransportWarning, VaultwardenDataWarning
from vaultwarden2.models import Card, Cipher, CipherType, CustomField, Login, PasswordHistoryEntry, SshKey, TotpSetup


@pytest.mark.parametrize(
  'body',
  [
    {'kdf': 0, 'kdfIterations': 1},  # downgrade: brute-forceable login hash
    {'kdf': 0, 'kdfIterations': 4_999},
    {'kdf': 1, 'kdfIterations': 1, 'kdfMemory': 64, 'kdfParallelism': 4},  # ... anything below them is refused
    {'kdf': 1, 'kdfIterations': 3, 'kdfMemory': 15, 'kdfParallelism': 4},
    {'kdf': 0, 'kdfIterations': 50_000_000},  # CPU exhaustion
    {'kdf': 1, 'kdfIterations': 3, 'kdfMemory': 1_000_000, 'kdfParallelism': 4},  # memory exhaustion
    {'kdf': 1, 'kdfIterations': 1000, 'kdfMemory': 64, 'kdfParallelism': 4},
    {'kdf': 1, 'kdfIterations': 3, 'kdfMemory': 1, 'kdfParallelism': 4},
  ],
)
def test_server_kdf_outside_safe_bounds_is_refused(body: dict[str, int]) -> None:
  with pytest.raises(CryptoError, match='unsafe KDF'):
    _core.parse_kdf(JsonObject(body))


def test_server_kdf_defaults_accepted() -> None:
  assert _core.parse_kdf(JsonObject({'kdf': 0, 'kdfIterations': 5_000})).iterations == 5_000  # legacy accounts and vaultwarden decoys
  assert _core.parse_kdf(JsonObject({'kdf': 0, 'kdfIterations': 600_000})) == KdfParams.pbkdf2()
  assert _core.parse_kdf(JsonObject({'kdf': 1, 'kdfIterations': 6, 'kdfMemory': 32, 'kdfParallelism': 4})) == KdfParams.argon2id()
  # the official apps' login minimums (bitwarden/clients Argon2KdfConfig.PRELOGIN_*) are accepted ...
  assert _core.parse_kdf(JsonObject({'kdf': 1, 'kdfIterations': 2, 'kdfMemory': 16, 'kdfParallelism': 1})).memory == 16


def test_invalid_utf8_raises_crypto_error_not_value_error() -> None:
  key = SymmetricKey.generate()
  with pytest.raises(CryptoError, match='UTF-8'):
    crypto.decrypt_str(crypto.encrypt(b'\xff\xfe', key), key)


def test_type0_bad_block_length_raises_crypto_error() -> None:
  key = SymmetricKey(b'\x01' * 32)
  with pytest.raises(CryptoError):
    crypto.decrypt(EncString(EncStringType.AES_CBC256_B64, b'short', b'\x00' * 16), key)


def test_corrupt_private_key_raises_crypto_error() -> None:
  key = SymmetricKey.generate()
  with pytest.raises(CryptoError, match='private key'):
    crypto.load_private_key(str(crypto.encrypt(b'not a key', key)), key)


def test_one_bad_item_does_not_break_vault_decryption() -> None:
  keys = _core.UserKeys(user_key=SymmetricKey.generate())
  good = {'id': 'ok', 'type': 2, 'name': str(crypto.encrypt('fine', keys.user_key))}
  bad = {'id': 'bad', 'type': 2, 'name': str(crypto.encrypt(b'\xff', keys.user_key))}
  with pytest.warns(VaultwardenDataWarning, match='could not be decrypted'):
    vault = _core.decrypt_vault({'profile': {'id': 'u', 'email': 'a@b.c'}, 'ciphers': [good, bad]}, keys)
  assert [c.id for c in vault.ciphers] == ['ok']
  assert vault.undecryptable == ('bad',)


def test_secrets_hidden_from_repr() -> None:
  secrets = ['pw-secret', 'totp-secret', '4111-secret', '123-secret', 'ssh-secret', 'field-secret', 'old-secret', 'JBSWY3DPEHPK3PXP']
  cipher = Cipher(
    id='x',
    type=CipherType.LOGIN,
    name='visible name',
    login=Login(username='visible user', password=secrets[0], totp=secrets[1]),
    card=Card(number=secrets[2], code=secrets[3]),
    ssh_key=SshKey(private_key=secrets[4]),
    fields=(CustomField(name='f', value=secrets[5], type=1),),
    password_history=(PasswordHistoryEntry(password=secrets[6], last_used_date=None),),
  )
  setup = TotpSetup(secret=secrets[7], uri=f'otpauth://totp/x?secret={secrets[7]}', verification_token='tok')
  text = repr(cipher) + repr(setup)
  assert 'visible name' in text
  assert 'visible user' in text
  for secret in secrets:
    assert secret not in text


@pytest.mark.parametrize(
  ('url', 'warns'), [('http://vault.example.org', True), ('https://vault.example.org', False), ('http://127.0.0.1:8080', False), ('http://vw.localhost', False)]
)
def test_plain_http_warns_for_remote_servers(url: str, *, warns: bool) -> None:
  from vaultwarden2 import VaultwardenClient  # noqa: PLC0415

  with warnings.catch_warnings(record=True) as caught:
    warnings.simplefilter('always')
    VaultwardenClient(url).close()
  assert any(issubclass(w.category, InsecureTransportWarning) for w in caught) == warns
