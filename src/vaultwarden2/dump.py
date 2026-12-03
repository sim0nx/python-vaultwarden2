# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Encrypted, compressed dump files of a vault or organization export.

Pipeline: JSON export (see [vaultwarden2.export][]) -> compress -> encrypt -> file.

Encryption: the passphrase is stretched with Argon2id (RFC 9106 parameters, random 16-byte salt per
file) into a 256-bit key for ChaCha20-Poly1305 (RFC 8439). The whole header (format version, KDF
parameters, salt, nonce, compressor name) is authenticated as associated data, so any change to the
file is detected on load.

Compression is pluggable: anything with ``compress(bytes) -> bytes`` and ``decompress(bytes) -> bytes``
works (``gzip``, ``bz2``, ``lzma``, ``zlib``, ``compression.zstd``...). The compressor's name is stored in
the header, so :func:`load_dump` picks the right one automatically for the well-known ones. The default
is zstd (``compression.zstd`` on Python 3.14+, else the optional ``zstandard`` package:
``pip install python-vaultwarden2[zstd]``), falling back to lzma.

File layout (big-endian)::

  magic 'VW2DUMP' + NUL (8) | version (1) | cipher (1) | kdf (1) | argon2 time cost (4) | memory KiB (4)
  | lanes (1) | salt (16) | nonce (12) | compressor name length (1) | compressor name | ciphertext+tag
"""

from __future__ import annotations

import importlib
import json
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from vaultwarden2.errors import CryptoError, VaultwardenError
from vaultwarden2.export import to_export_json

if TYPE_CHECKING:
  from vaultwarden2.models import OrganizationExport, Vault

MAGIC = b'VW2DUMP\0'
FORMAT_VERSION = 1
CIPHER_CHACHA20_POLY1305 = 1
KDF_ARGON2ID = 1
SALT_SIZE = 16
NONCE_SIZE = 12
_PARAMS = struct.Struct('>BBBIIB')
MAX_MEMORY_KIB = 4 * 1024 * 1024
"""Refuse files asking for more than 4 GiB of Argon2 memory (protects against hostile headers)."""
MAX_TIME_COST = 64
MAX_LANES = 255
"""The header stores the lane count in one byte."""


class Compressor(Protocol):
  """Anything with ``compress`` and ``decompress`` functions.

  For example the modules ``gzip``, ``bz2``, ``lzma``, ``zlib`` or ``compression.zstd``.
  """

  def compress(self, data: bytes, /) -> bytes:
    """Compress data.

    Args:
      data: The data.

    Returns:
      The compressed data.
    """
    ...

  def decompress(self, data: bytes, /) -> bytes:
    """Decompress data.

    Args:
      data: The compressed data.

    Returns:
      The original data.
    """
    ...


class _NoCompression:
  """A compressor that stores data unchanged."""

  @staticmethod
  def compress(data: bytes, /) -> bytes:
    """Return the data unchanged.

    Args:
      data: The data.

    Returns:
      The same data.
    """
    return data

  @staticmethod
  def decompress(data: bytes, /) -> bytes:
    """Return the data unchanged.

    Args:
      data: The data.

    Returns:
      The same data.
    """
    return data


NO_COMPRESSION: Compressor = _NoCompression()
"""Pass as ``compressor`` to store the JSON uncompressed."""


@dataclass(frozen=True, slots=True)
class Argon2Params:
  """Cost of the passphrase key derivation (Argon2id).

  The defaults are RFC 9106's second recommended option. Raise them for long-term archives; every load of the
  file pays the same cost. Files are only written within the range they can be read back with: time cost 1-64,
  lanes 1-255, memory from 8 KiB per lane up to 4 GiB.

  Attributes:
    time_cost: Passes over memory.
    memory_kib: Memory in KiB.
    lanes: Parallel lanes.
  """

  time_cost: int = 3
  memory_kib: int = 64 * 1024
  lanes: int = 4


def _zstd() -> Compressor | None:
  """The zstd module, if available.

  Returns:
    ``compression.zstd`` (Python 3.14+) or ``zstandard`` (extra ``zstd``), or None.
  """
  for module in ('compression.zstd', 'zstandard'):
    try:
      return cast('Compressor', importlib.import_module(module))
    except ImportError:
      continue
  return None


_STDLIB = {'gzip', 'bz2', 'lzma', 'zlib'}


def compressor_by_name(name: str) -> Compressor:
  """Find the compressor for a name stored in a dump header.

  Args:
    name: ``'zstd'``, ``'lzma'``, ``'gzip'``, ``'bz2'``, ``'zlib'`` or ``'none'``.

  Returns:
    The compressor.

  Raises:
    VaultwardenError: zstd is needed but not available, or the name is unknown (pass the compressor
      explicitly).
  """
  if name == 'none':
    return NO_COMPRESSION
  if name == 'zstd':
    zstd = _zstd()
    if zstd is None:
      raise VaultwardenError('file is zstd-compressed: use Python 3.14+ or install the zstd extra (pip install python-vaultwarden2[zstd])')
    return zstd
  if name in _STDLIB:
    return cast('Compressor', importlib.import_module(name))
  raise VaultwardenError(f'unknown compressor {name!r}; pass it explicitly via compressor=')


def default_compressor() -> tuple[str, Compressor]:
  """The compressor used when none is given.

  Returns:
    ``('zstd', module)`` when zstd is available (Python 3.14+ or the ``zstd`` extra), else ``('lzma', lzma)``.
  """
  zstd = _zstd()
  if zstd is not None:
    return 'zstd', zstd
  return 'lzma', compressor_by_name('lzma')


def _name_of(compressor: Compressor) -> str:
  """The name stored in the dump header for a compressor.

  Args:
    compressor: The compressor.

  Returns:
    Its name; both zstd modules map to ``'zstd'``.
  """
  if compressor is NO_COMPRESSION:
    return 'none'
  name = getattr(compressor, '__name__', None) or getattr(compressor, 'name', None) or type(compressor).__name__
  if name in {'compression.zstd', 'zstandard'}:
    return 'zstd'
  return str(name).removeprefix('compression.')


def _check_params(params: Argon2Params) -> None:
  """Check Argon2id settings against the limits ``decrypt_dump`` accepts, so every written file can be read back.

  Args:
    params: The settings.

  Raises:
    CryptoError: A value is out of range: time cost 1-64, lanes 1-255, memory from 8 KiB per lane up to 4 GiB.
  """
  if not (1 <= params.time_cost <= MAX_TIME_COST and 1 <= params.lanes <= MAX_LANES and 8 * params.lanes <= params.memory_kib <= MAX_MEMORY_KIB):
    raise CryptoError(f'Argon2 settings out of range ({params}): time cost 1-{MAX_TIME_COST}, lanes 1-{MAX_LANES}, memory 8 KiB per lane to 4 GiB')


def _derive_key(passphrase: str, salt: bytes, params: Argon2Params) -> bytes:
  """Derive the file key from the passphrase with Argon2id.

  Args:
    passphrase: The passphrase.
    salt: The random salt from the file header.
    params: The Argon2id cost.

  Returns:
    The 32-byte key.

  Raises:
    CryptoError: The passphrase is empty.
  """
  if not passphrase:
    raise CryptoError('empty passphrase')
  return Argon2id(salt=salt, length=32, iterations=params.time_cost, lanes=params.lanes, memory_cost=params.memory_kib).derive(passphrase.encode())


def encrypt_dump(
  data: bytes,
  passphrase: str,
  *,
  compressor: Compressor | None = None,
  compressor_name: str | None = None,
  argon2: Argon2Params | None = None,
) -> bytes:
  """Compress and encrypt data into the dump format.

  Args:
    data: The plaintext.
    passphrase: The passphrase the key is derived from.
    compressor: The compressor; defaults to zstd when available, else lzma. ``NO_COMPRESSION`` stores the data
      uncompressed.
    compressor_name: The name stored in the header. Defaults to the module name; needed for custom compressors
      so they can be found again (or pass the same object to ``decrypt_dump``).
    argon2: The key derivation cost; defaults to RFC 9106 parameters.

  Returns:
    The complete file content.

  Raises:
    CryptoError: The passphrase is empty, or ``argon2`` is outside the range ``decrypt_dump`` accepts (time cost
      1-64, lanes 1-255, memory from 8 KiB per lane up to 4 GiB).
    VaultwardenError: The compressor name is longer than 255 bytes.
  """
  if compressor is None:
    name, compressor = default_compressor()
  else:
    name = compressor_name or _name_of(compressor)
  encoded_name = name.encode()
  if len(encoded_name) > 255:
    raise VaultwardenError('compressor name too long')
  params = argon2 or Argon2Params()
  _check_params(params)
  salt, nonce = os.urandom(SALT_SIZE), os.urandom(NONCE_SIZE)
  header = (
    MAGIC
    + _PARAMS.pack(FORMAT_VERSION, CIPHER_CHACHA20_POLY1305, KDF_ARGON2ID, params.time_cost, params.memory_kib, params.lanes)
    + salt
    + nonce
    + bytes([len(encoded_name)])
    + encoded_name
  )
  key = _derive_key(passphrase, salt, params)
  return header + ChaCha20Poly1305(key).encrypt(nonce, compressor.compress(data), header)


def decrypt_dump(blob: bytes, passphrase: str, *, compressor: Compressor | None = None) -> bytes:
  """Decrypt and decompress a dump.

  Args:
    blob: The complete file content.
    passphrase: The passphrase.
    compressor: The compressor to use instead of the one named in the header (needed for custom compressors).

  Returns:
    The plaintext.

  Raises:
    CryptoError: Not a dump, an unsupported version, out-of-range KDF settings, a wrong passphrase or a modified
      file.
    VaultwardenError: The compressor named in the header is not available.
  """
  if not blob.startswith(MAGIC):
    raise CryptoError('not a vaultwarden2 dump file')
  offset = len(MAGIC)
  try:
    version, cipher, kdf, time_cost, memory_kib, lanes = _PARAMS.unpack_from(blob, offset)
  except struct.error as e:
    raise CryptoError('truncated dump header') from e
  offset += _PARAMS.size
  if (version, cipher, kdf) != (FORMAT_VERSION, CIPHER_CHACHA20_POLY1305, KDF_ARGON2ID):
    raise CryptoError(f'unsupported dump format (version {version}, cipher {cipher}, kdf {kdf})')
  try:
    _check_params(Argon2Params(time_cost, memory_kib, lanes))
  except CryptoError as e:
    raise CryptoError('dump header has out-of-range KDF parameters') from e
  salt, nonce = blob[offset : offset + SALT_SIZE], blob[offset + SALT_SIZE : offset + SALT_SIZE + NONCE_SIZE]
  offset += SALT_SIZE + NONCE_SIZE
  if len(blob) <= offset:
    raise CryptoError('truncated dump header')
  name_len = blob[offset]
  name = blob[offset + 1 : offset + 1 + name_len].decode(errors='replace')
  offset += 1 + name_len
  header, ciphertext = blob[:offset], blob[offset:]
  key = _derive_key(passphrase, salt, Argon2Params(time_cost, memory_kib, lanes))
  try:
    compressed = ChaCha20Poly1305(key).decrypt(nonce, ciphertext, header)
  except InvalidTag as e:
    raise CryptoError('wrong passphrase or modified/corrupted dump file') from e
  return (compressor or compressor_by_name(name)).decompress(compressed)


def write_dump(
  source: Vault | OrganizationExport,
  path: str | os.PathLike[str],
  passphrase: str,
  *,
  compressor: Compressor | None = None,
  compressor_name: str | None = None,
  argon2: Argon2Params | None = None,
) -> None:
  """Write a personal or organization export as an encrypted, compressed JSON export file.

  Args:
    source: The decrypted vault (personal export) or organization export.
    path: The file to create; it must not exist yet and is created with mode ``0600``.
    passphrase: The passphrase protecting the file.
    compressor: The compressor (see ``encrypt_dump``).
    compressor_name: The name stored in the header (see ``encrypt_dump``).
    argon2: The key derivation cost.

  Raises:
    FileExistsError: ``path`` exists already.
    CryptoError: The passphrase is empty, or ``argon2`` is out of range.
  """
  blob = encrypt_dump(to_export_json(source).encode(), passphrase, compressor=compressor, compressor_name=compressor_name, argon2=argon2)
  fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
  with os.fdopen(fd, 'wb') as f:
    f.write(blob)


def load_dump(path: str | os.PathLike[str], passphrase: str, *, compressor: Compressor | None = None) -> dict[str, Any]:
  """Read a dump file back into the JSON export structure.

  Args:
    path: The dump file.
    passphrase: The passphrase.
    compressor: The compressor to use instead of the one named in the header.

  Returns:
    The export dict (``{'encrypted': False, 'items': [...], ...}``).

  Raises:
    CryptoError: Wrong passphrase, modified file or not a dump.
    VaultwardenError: The content is not a JSON export, or the compressor is not available.
  """
  data = decrypt_dump(Path(path).read_bytes(), passphrase, compressor=compressor)
  result = json.loads(data)
  if not isinstance(result, dict):
    raise VaultwardenError('dump does not contain a JSON export')
  return result
