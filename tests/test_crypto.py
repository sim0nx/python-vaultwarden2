# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Crypto tests. Known-answer vectors come from the official SDK's tests (bitwarden/sdk-internal, bitwarden-crypto master_key.rs); the e-mail addresses are part of those vectors."""

from __future__ import annotations

import base64
import hashlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from vaultwarden2 import crypto
from vaultwarden2.crypto import EncString, EncStringType, KdfParams, SymmetricKey
from vaultwarden2.errors import CryptoError


@pytest.mark.parametrize('email', ['test@bitwarden.com', 'TEST@bitwarden.com', ' test@bitwarden.com'])
def test_pbkdf2_master_password_hash_kat(email: str) -> None:
  master_key = crypto.make_master_key('asdfasdf', email, KdfParams.pbkdf2(100_000))
  assert crypto.master_password_hash(master_key, 'asdfasdf') == 'wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw='


def test_argon2id_master_password_hash_kat() -> None:
  master_key = crypto.make_master_key('asdfasdf', 'test_salt', KdfParams.argon2id(iterations=4, memory=32, parallelism=2))
  assert crypto.master_password_hash(master_key, 'asdfasdf') == 'PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ='


def test_decrypt_legacy_type0_user_key_kat() -> None:
  master_key = base64.b64decode('hvBMMb1t79YssFZkpetYsM3deyVuQv4r88Uj9gvYe08=')
  protected = '0.tn/heK4HLbbEe+yEkC+kvw==|8QM94f7aVTtjm/bmvRdVxOxiLiiZtHYYO7+oBdjFCkilncesx0iVrXPl+tMKqW+Jo7+FtZdPNsTrL6RdoG7i5QbCRVwK+9010+xm7MTQY8s='
  user_key = crypto.decrypt_user_key(protected, master_key)
  assert user_key.enc_key == bytes.fromhex('74aabb2b50d4c1caeab5394297f93b2f46103904aa4e55f198e85b390957d1f5')
  assert user_key.mac_key is not None
  assert user_key.mac_key == bytes.fromhex('28f56a8c02e18ad562df5ca887d016c21f15b2fccbc623ae35dafe97eb390762')


def test_encstring_parse_serialize_roundtrip() -> None:
  value = '2.pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==|Q6PkuT+KX/axrgN9ubD5Ajk2YNwxQkgs3WJM0S0wtG8='
  enc = EncString.parse(value)
  assert enc.type == EncStringType.AES_CBC256_HMAC_SHA256_B64
  assert str(enc) == value


@pytest.mark.parametrize(
  'value',
  [
    '2.AAECAw==|Y3Q=|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=',  # 4 byte iv
    '2.AAECAwQFBgcICQoLDA0ODw==|Y3Q=|AAECAw==',  # 4 byte mac
    '2.!!!!|Y3Q=|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=',  # bad base64
    '9.ABC',  # unknown type
    '7.ABC',  # COSE, unsupported
    'nonsense',
  ],
)
def test_encstring_parse_rejects_malformed(value: str) -> None:
  with pytest.raises(CryptoError):
    EncString.parse(value)


@pytest.mark.parametrize('text', ['', 'hello', 'ünïcödé 🔑', 'x' * 1000])
def test_encrypt_decrypt_roundtrip(text: str) -> None:
  key = SymmetricKey.generate()
  enc = crypto.encrypt(text, key)
  assert crypto.decrypt_str(str(enc), key) == text


def test_decrypt_wrong_key_fails_on_mac() -> None:
  enc = crypto.encrypt('secret', SymmetricKey.generate())
  with pytest.raises(CryptoError, match='MAC'):
    crypto.decrypt(enc, SymmetricKey.generate())


def test_decrypt_tampered_ciphertext_fails() -> None:
  key = SymmetricKey.generate()
  enc = crypto.encrypt('secret', key)
  tampered = EncString(enc.type, bytes([enc.data[0] ^ 1]) + enc.data[1:], enc.iv, enc.mac)
  with pytest.raises(CryptoError):
    crypto.decrypt(tampered, key)


def test_user_key_wrap_unwrap_with_stretched_master_key() -> None:
  master_key = crypto.make_master_key('pw', 'a@b.c', KdfParams.pbkdf2(1000))
  user_key = SymmetricKey.generate()
  protected = crypto.encrypt(user_key.to_bytes(), SymmetricKey.stretch(master_key))
  assert crypto.decrypt_user_key(str(protected), master_key) == user_key


def test_rsa_keypair_and_shared_key_roundtrip() -> None:
  user_key = SymmetricKey.generate()
  public_b64, encrypted_private = crypto.generate_key_pair(user_key)
  private = crypto.load_private_key(encrypted_private, user_key)
  public = serialization.load_der_public_key(base64.b64decode(public_b64))
  org_key = SymmetricKey.generate()
  shared = crypto.rsa_encrypt(org_key.to_bytes(), public)  # type: ignore[arg-type]
  assert shared.type == EncStringType.RSA2048_OAEP_SHA1_B64
  assert SymmetricKey.from_bytes(crypto.rsa_decrypt(str(shared), private)) == org_key


def test_symmetric_key_repr_hides_material() -> None:
  key = SymmetricKey.generate()
  assert key.enc_key.hex() not in repr(key)


def test_is_enc_string() -> None:
  assert crypto.is_enc_string('2.a|b|c')
  assert not crypto.is_enc_string('2023-01-01')
  assert not crypto.is_enc_string(None)


def test_ssh_fingerprint_matches_openssh_format() -> None:
  private = ed25519.Ed25519PrivateKey.generate()
  pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()).decode()
  public, fingerprint = crypto.ssh_public_key_and_fingerprint(pem)
  expected_public = private.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
  assert public == expected_public
  blob = base64.b64decode(expected_public.split()[1])
  assert fingerprint == 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
  with pytest.raises(CryptoError):
    crypto.ssh_public_key_and_fingerprint('not a key')
