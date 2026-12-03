# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Encrypted dump format tests (no server)."""

from __future__ import annotations

import bz2
import gzip
import lzma
import stat
import zlib
from typing import TYPE_CHECKING

import pytest

from vaultwarden2 import CryptoError, VaultwardenError, dump
from vaultwarden2.dump import NO_COMPRESSION, Argon2Params
from vaultwarden2.models import Cipher, CipherType, Folder, Profile, Vault

if TYPE_CHECKING:
  from pathlib import Path

FAST = Argon2Params(time_cost=1, memory_kib=8 * 1024, lanes=1)
DATA = b'{"encrypted": false, "items": []}' * 50


@pytest.mark.parametrize('compressor', [gzip, bz2, lzma, zlib, NO_COMPRESSION], ids=['gzip', 'bz2', 'lzma', 'zlib', 'none'])
def test_roundtrip_stdlib_compressors(compressor: dump.Compressor) -> None:
  blob = dump.encrypt_dump(DATA, 'pass', compressor=compressor, argon2=FAST)
  assert DATA not in blob
  assert dump.decrypt_dump(blob, 'pass') == DATA  # compressor found again by its stored name


def test_default_compressor_is_zstd_when_available() -> None:
  name, _ = dump.default_compressor()
  expected = 'zstd' if dump._zstd() is not None else 'lzma'  # noqa: SLF001 - Python 3.14+ or the zstd extra
  assert name == expected
  blob = dump.encrypt_dump(DATA, 'pass', argon2=FAST)
  assert expected.encode() in blob[:80]
  assert dump.decrypt_dump(blob, 'pass') == DATA


def test_default_falls_back_to_lzma_without_zstd(monkeypatch: pytest.MonkeyPatch) -> None:
  monkeypatch.setattr(dump, '_zstd', lambda: None)
  assert dump.default_compressor()[0] == 'lzma'
  blob = dump.encrypt_dump(DATA, 'pass', argon2=FAST)
  assert dump.decrypt_dump(blob, 'pass') == DATA
  # a genuine zstd-labelled file cannot be opened without zstd support, with a helpful message
  zstd_blob = dump.encrypt_dump(DATA, 'pass', compressor=NO_COMPRESSION, compressor_name='zstd', argon2=FAST)
  with pytest.raises(VaultwardenError, match='zstd extra'):
    dump.decrypt_dump(zstd_blob, 'pass')


def test_custom_compressor_needs_name_or_object_on_load() -> None:
  class Reverse:
    @staticmethod
    def compress(data: bytes, /) -> bytes:
      return data[::-1]

    @staticmethod
    def decompress(data: bytes, /) -> bytes:
      return data[::-1]

  blob = dump.encrypt_dump(DATA, 'pass', compressor=Reverse(), compressor_name='reverse', argon2=FAST)
  with pytest.raises(VaultwardenError, match='unknown compressor'):
    dump.decrypt_dump(blob, 'pass')
  assert dump.decrypt_dump(blob, 'pass', compressor=Reverse()) == DATA


def test_wrong_passphrase() -> None:
  blob = dump.encrypt_dump(DATA, 'pass', argon2=FAST)
  with pytest.raises(CryptoError, match='wrong passphrase'):
    dump.decrypt_dump(blob, 'other')


@pytest.mark.parametrize('position', ['header', 'ciphertext', 'tag'])
def test_any_modification_is_detected(position: str) -> None:
  blob = bytearray(dump.encrypt_dump(DATA, 'pass', compressor=gzip, argon2=FAST))
  index = {'header': len(dump.MAGIC) + dump._PARAMS.size + 3, 'ciphertext': len(blob) - 40, 'tag': len(blob) - 1}[position]  # noqa: SLF001
  blob[index] ^= 0x01
  with pytest.raises(CryptoError):
    dump.decrypt_dump(bytes(blob), 'pass')


def test_compressor_name_is_authenticated() -> None:
  blob = dump.encrypt_dump(DATA, 'pass', compressor=gzip, argon2=FAST)
  with pytest.raises(CryptoError):
    dump.decrypt_dump(blob.replace(b'\x04gzip', b'\x04lzma', 1), 'pass')


def test_hostile_kdf_parameters_rejected_before_derivation() -> None:
  blob = bytearray(dump.encrypt_dump(DATA, 'pass', compressor=gzip, argon2=FAST))
  offset = len(dump.MAGIC)
  blob[offset : offset + dump._PARAMS.size] = dump._PARAMS.pack(1, 1, 1, 1, 64 * 1024 * 1024, 1)  # noqa: SLF001 - 64 GiB
  with pytest.raises(CryptoError, match='out-of-range'):
    dump.decrypt_dump(bytes(blob), 'pass')


@pytest.mark.parametrize('blob', [b'', b'not a dump', dump.MAGIC, dump.MAGIC + b'\x02\x01\x01' + bytes(30)])
def test_garbage_rejected(blob: bytes) -> None:
  with pytest.raises(CryptoError):
    dump.decrypt_dump(blob, 'pass')


def test_empty_passphrase_rejected() -> None:
  with pytest.raises(CryptoError, match='empty'):
    dump.encrypt_dump(DATA, '', argon2=FAST)


def test_salt_and_nonce_are_fresh() -> None:
  a = dump.encrypt_dump(DATA, 'pass', compressor=gzip, argon2=FAST)
  b = dump.encrypt_dump(DATA, 'pass', compressor=gzip, argon2=FAST)
  assert a != b


def test_write_and_load_file(tmp_path: Path) -> None:
  vault = Vault(
    profile=Profile(id='u', email='a@b.c'),
    folders=(Folder(id='f', name='Work'),),
    ciphers=(Cipher(id='n', type=CipherType.SECURE_NOTE, name='Note', notes='secret'),),
  )
  path = tmp_path / 'vault.vwdump'
  dump.write_dump(vault, path, 'pass', argon2=FAST)
  assert stat.S_IMODE(path.stat().st_mode) == 0o600
  assert b'secret' not in path.read_bytes()
  loaded = dump.load_dump(path, 'pass')
  assert loaded['folders'] == [{'id': 'f', 'name': 'Work'}]
  assert loaded['items'][0]['notes'] == 'secret'
  with pytest.raises(FileExistsError):
    dump.write_dump(vault, path, 'pass', argon2=FAST)
