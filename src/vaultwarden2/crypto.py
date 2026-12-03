# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Vaultwarden client-side cryptography, without any network access.

Most users never need this module: the clients encrypt and decrypt automatically. It is public for tooling
and for verifying the library's behaviour.

Covers key derivation (PBKDF2-SHA256, Argon2id), the server authentication hash, key stretching, and the
encrypted-string (``EncString``) formats Vaultwarden uses:

* type 0: AES-256-CBC without MAC (legacy, read only)
* type 2: AES-256-CBC + HMAC-SHA256 (``iv|ciphertext|mac``), the current format
* types 3 and 4: RSA-2048-OAEP with SHA-256 or SHA-1 (sharing organization keys)
* types 5 and 6: as 3 and 4 with a deprecated, ignored HMAC part

Type 7 (COSE, the newer "v2" cryptography of the official apps) is not supported; vaultwarden 1.37 does not use it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING, Self

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from vaultwarden2._compat import override
from vaultwarden2.errors import CryptoError

if TYPE_CHECKING:
  from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

KEY_SIZE = 32
IV_SIZE = 16
MAC_SIZE = 32
MIN_RSA_KEY_BITS = 2048
"""Smallest RSA public key anything is encrypted to (account keys are 2048 bits)."""


class KdfType(IntEnum):
  """Key derivation function of an account.

  Attributes:
    PBKDF2_SHA256: PBKDF2 with SHA-256 (iterations only).
    ARGON2ID: Argon2id (iterations, memory and parallelism).
  """

  PBKDF2_SHA256 = 0
  ARGON2ID = 1


@dataclass(frozen=True, slots=True, kw_only=True)
class KdfParams:
  """Key derivation settings of an account.

  Attributes:
    type: The algorithm.
    iterations: PBKDF2 iterations, or the Argon2id time cost (passes).
    memory: Argon2id memory in MiB; None for PBKDF2.
    parallelism: Argon2id lanes; None for PBKDF2.
  """

  type: KdfType
  iterations: int
  memory: int | None = None
  parallelism: int | None = None

  @classmethod
  def pbkdf2(cls, iterations: int = 600_000) -> Self:
    """PBKDF2-SHA256 settings. The default is vaultwarden's and the official apps' (600000 iterations).

    Args:
      iterations: Number of iterations. vaultwarden accepts 100000 or more; this library allows up to 2000000.

    Returns:
      The settings.
    """
    return cls(type=KdfType.PBKDF2_SHA256, iterations=iterations)

  @classmethod
  def argon2id(cls, iterations: int = 6, memory: int = 32, parallelism: int = 4) -> Self:
    """Argon2id settings. The defaults are those of the official apps (6 passes, 32 MiB, 4 lanes).

    Args:
      iterations: Time cost (passes), 2-10 for use with this library and the official apps.
      memory: Memory in MiB, 16-1024.
      parallelism: Lanes, 1-16.

    Returns:
      The settings.
    """
    return cls(type=KdfType.ARGON2ID, iterations=iterations, memory=memory, parallelism=parallelism)


def normalize_email(email: str) -> str:
  """Normalize an email address the way the official apps do before using it as KDF salt.

  Args:
    email: The email address.

  Returns:
    The address without surrounding spaces, lowercased.
  """
  return email.strip().lower()


def make_master_key(password: str, email: str, kdf: KdfParams) -> bytes:
  """Derive the 32-byte master key from the master password, salted with the email address.

  Args:
    password: The master password.
    email: The account's email address (normalized before use).
    kdf: The account's KDF settings.

  Returns:
    The master key.

  Raises:
    CryptoError: Argon2id settings without memory or parallelism, or an unsupported KDF type.
  """
  pw = password.encode()
  salt = normalize_email(email).encode()
  if kdf.type == KdfType.PBKDF2_SHA256:
    return hashlib.pbkdf2_hmac('sha256', pw, salt, kdf.iterations, KEY_SIZE)
  if kdf.type == KdfType.ARGON2ID:
    if kdf.memory is None or kdf.parallelism is None:
      raise CryptoError('Argon2id needs memory and parallelism')
    return Argon2id(
      salt=hashlib.sha256(salt).digest(),
      length=KEY_SIZE,
      iterations=kdf.iterations,
      lanes=kdf.parallelism,
      memory_cost=kdf.memory * 1024,
    ).derive(pw)
  raise CryptoError(f'unsupported KDF type {kdf.type}')


def master_password_hash(master_key: bytes, password: str) -> str:
  """The server authentication hash, sent instead of the password at login.

  Args:
    master_key: The master key.
    password: The master password.

  Returns:
    The base64 hash (PBKDF2-SHA256 of the master key, salted with the password, one iteration).
  """
  return base64.b64encode(hashlib.pbkdf2_hmac('sha256', master_key, password.encode(), 1, KEY_SIZE)).decode()


def _hkdf_expand(prk: bytes, info: bytes) -> bytes:
  """HKDF-Expand with SHA-256 to 32 bytes.

  Args:
    prk: The pseudo-random key (here: the master key).
    info: The context string (``enc`` or ``mac``).

  Returns:
    The derived key.
  """
  return HKDFExpand(algorithm=hashes.SHA256(), length=KEY_SIZE, info=info).derive(prk)


@dataclass(frozen=True, slots=True)
class SymmetricKey:
  """An AES-256 key, optionally paired with an HMAC-SHA256 key. Key material never appears in ``repr()``.

  Attributes:
    enc_key: The 32-byte encryption key.
    mac_key: The 32-byte MAC key, or None for legacy encryption-only keys.
  """

  enc_key: bytes
  mac_key: bytes | None = None

  def __post_init__(self) -> None:
    """Reject keys of the wrong size.

    Raises:
      CryptoError: A key is not 32 bytes long.
    """
    if len(self.enc_key) != KEY_SIZE or (self.mac_key is not None and len(self.mac_key) != KEY_SIZE):
      raise CryptoError('invalid symmetric key size')

  @override
  def __repr__(self) -> str:
    """Describe the key without its material.

    Returns:
      ``SymmetricKey(mac=yes)`` or ``SymmetricKey(mac=no)``.
    """
    return f'SymmetricKey(mac={"yes" if self.mac_key else "no"})'

  @classmethod
  def from_bytes(cls, data: bytes) -> Self:
    """Build a key from raw bytes.

    Args:
      data: 64 bytes (encryption key followed by MAC key) or 32 bytes (encryption key only).

    Returns:
      The key.

    Raises:
      CryptoError: The length is neither 64 nor 32.
    """
    if len(data) == 2 * KEY_SIZE:
      return cls(data[:KEY_SIZE], data[KEY_SIZE:])
    if len(data) == KEY_SIZE:
      return cls(data)
    raise CryptoError(f'invalid symmetric key length {len(data)}')

  @classmethod
  def generate(cls) -> Self:
    """Create a new random encryption + MAC key.

    Returns:
      The key.
    """
    return cls(os.urandom(KEY_SIZE), os.urandom(KEY_SIZE))

  @classmethod
  def stretch(cls, master_key: bytes) -> Self:
    """Stretch a master key into encryption and MAC keys (HKDF-Expand with ``enc`` and ``mac``).

    Args:
      master_key: The 32-byte master key.

    Returns:
      The stretched key, used to wrap the user key.
    """
    return cls(_hkdf_expand(master_key, b'enc'), _hkdf_expand(master_key, b'mac'))

  def to_bytes(self) -> bytes:
    """The raw key bytes.

    Returns:
      The encryption key, followed by the MAC key if present.
    """
    return self.enc_key + (self.mac_key or b'')


class EncStringType(IntEnum):
  """Encrypted-string formats.

  Attributes:
    AES_CBC256_B64: AES-256-CBC without MAC (legacy).
    AES_CBC256_HMAC_SHA256_B64: AES-256-CBC with HMAC-SHA256, the current format.
    RSA2048_OAEP_SHA256_B64: RSA-OAEP with SHA-256.
    RSA2048_OAEP_SHA1_B64: RSA-OAEP with SHA-1 (used for organization keys).
    RSA2048_OAEP_SHA256_HMAC_SHA256_B64: As RSA-OAEP-SHA256, with a deprecated MAC part.
    RSA2048_OAEP_SHA1_HMAC_SHA256_B64: As RSA-OAEP-SHA1, with a deprecated MAC part.
    COSE_ENCRYPT0_B64: v2 cryptography (COSE); recognised but not supported.
  """

  AES_CBC256_B64 = 0
  AES_CBC256_HMAC_SHA256_B64 = 2
  RSA2048_OAEP_SHA256_B64 = 3
  RSA2048_OAEP_SHA1_B64 = 4
  RSA2048_OAEP_SHA256_HMAC_SHA256_B64 = 5
  RSA2048_OAEP_SHA1_HMAC_SHA256_B64 = 6
  COSE_ENCRYPT0_B64 = 7


_RSA_TYPES = {
  EncStringType.RSA2048_OAEP_SHA256_B64,
  EncStringType.RSA2048_OAEP_SHA1_B64,
  EncStringType.RSA2048_OAEP_SHA256_HMAC_SHA256_B64,
  EncStringType.RSA2048_OAEP_SHA1_HMAC_SHA256_B64,
}


def _b64d(value: str) -> bytes:
  """Strict base64 decoding.

  Args:
    value: The base64 text.

  Returns:
    The decoded bytes.

  Raises:
    CryptoError: The text is not valid base64.
  """
  try:
    return base64.b64decode(value, validate=True)
  except ValueError as e:
    raise CryptoError('invalid base64 in EncString') from e


@dataclass(frozen=True, slots=True)
class EncString:
  """A parsed encrypted string: ``<type>.<iv>|<ciphertext>|<mac>`` (symmetric) or ``<type>.<ciphertext>`` (RSA).

  Attributes:
    type: The format.
    data: The ciphertext.
    iv: The initialisation vector (symmetric formats), else None.
    mac: The HMAC (type 2), else None.
  """

  type: EncStringType
  data: bytes
  iv: bytes | None = None
  mac: bytes | None = None

  @classmethod
  def parse(cls, value: str) -> Self:
    """Parse the string form.

    Args:
      value: The encrypted string, for example ``2.<iv>|<ciphertext>|<mac>``.

    Returns:
      The parsed value.

    Raises:
      CryptoError: Malformed, unsupported (type 7 or unknown) or with wrong IV/MAC sizes.
    """
    head, sep, rest = value.partition('.')
    if not sep or not head.isdigit():
      raise CryptoError('malformed EncString')
    try:
      enc_type = EncStringType(int(head))
    except ValueError as e:
      raise CryptoError(f'unsupported EncString type {head}') from e
    parts = rest.split('|')
    if enc_type == EncStringType.AES_CBC256_B64 and len(parts) == 2:
      iv, data = (_b64d(p) for p in parts)
      mac = None
    elif enc_type == EncStringType.AES_CBC256_HMAC_SHA256_B64 and len(parts) == 3:
      iv, data, mac = (_b64d(p) for p in parts)
    elif enc_type in _RSA_TYPES and len(parts) in {1, 2}:
      return cls(enc_type, _b64d(parts[0]))
    elif enc_type == EncStringType.COSE_ENCRYPT0_B64:
      raise CryptoError('COSE (type 7) EncStrings are not supported yet')
    else:
      raise CryptoError(f'malformed EncString of type {enc_type.value}')
    if len(iv) != IV_SIZE or (mac is not None and len(mac) != MAC_SIZE):
      raise CryptoError('malformed EncString (iv/mac size)')
    return cls(enc_type, data, iv, mac)

  @override
  def __str__(self) -> str:
    """Serialize to the string form.

    Returns:
      The encrypted string.
    """
    parts = [self.iv, self.data, self.mac] if self.iv is not None else [self.data]
    return f'{self.type.value}.' + '|'.join(base64.b64encode(p).decode() for p in parts if p is not None)


def is_enc_string(value: object) -> bool:
  """Whether a value looks like a symmetric (type 0 or 2) encrypted string.

  Args:
    value: Any value.

  Returns:
    True for strings like ``2.xxx|yyy|zzz``.
  """
  return isinstance(value, str) and len(value) > 2 and value[0] in '02' and value[1] == '.' and '|' in value


def encrypt(plaintext: bytes | str, key: SymmetricKey) -> EncString:
  """Encrypt with AES-256-CBC + HMAC-SHA256 (type 2), with a fresh random IV.

  Args:
    plaintext: The data; strings are UTF-8 encoded.
    key: A key with MAC part.

  Returns:
    The encrypted string.

  Raises:
    CryptoError: The key has no MAC part.
  """
  if key.mac_key is None:
    raise CryptoError('encryption needs a key with a MAC part')
  data = plaintext.encode() if isinstance(plaintext, str) else plaintext
  iv = os.urandom(IV_SIZE)
  padder = padding.PKCS7(128).padder()
  padded = padder.update(data) + padder.finalize()
  encryptor = Cipher(algorithms.AES(key.enc_key), modes.CBC(iv)).encryptor()
  ct = encryptor.update(padded) + encryptor.finalize()
  mac = hmac.digest(key.mac_key, iv + ct, 'sha256')
  return EncString(EncStringType.AES_CBC256_HMAC_SHA256_B64, ct, iv, mac)


def decrypt(value: EncString | str, key: SymmetricKey) -> bytes:
  """Decrypt a type 0 or type 2 encrypted string. The MAC is verified before decrypting.

  Args:
    value: The encrypted string, parsed or as text.
    key: The key. Type 2 needs a key with MAC part; type 0 is only accepted for encryption-only keys.

  Returns:
    The plaintext bytes.

  Raises:
    CryptoError: Wrong key, tampered data (MAC mismatch), invalid ciphertext or an RSA format.
  """
  enc = EncString.parse(value) if isinstance(value, str) else value
  if enc.iv is None:
    raise CryptoError(f'EncString type {enc.type.value} is not symmetric')
  if enc.type == EncStringType.AES_CBC256_HMAC_SHA256_B64:
    if key.mac_key is None or enc.mac is None:
      raise CryptoError('MAC key or MAC missing')
    if not hmac.compare_digest(hmac.digest(key.mac_key, enc.iv + enc.data, 'sha256'), enc.mac):
      raise CryptoError('MAC mismatch (wrong key or tampered data)')
  elif key.mac_key is not None:
    # Type 0 strings carry no MAC; the official apps only accept them with enc-only keys.
    raise CryptoError('unauthenticated EncString (type 0) for a key with MAC')
  try:
    decryptor = Cipher(algorithms.AES(key.enc_key), modes.CBC(enc.iv)).decryptor()
    padded = decryptor.update(enc.data) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()
  except ValueError as e:  # bad block length or padding
    raise CryptoError('invalid ciphertext') from e


def decrypt_str(value: EncString | str, key: SymmetricKey) -> str:
  """Decrypt and decode as UTF-8.

  Args:
    value: The encrypted string, parsed or as text.
    key: The key.

  Returns:
    The plaintext text.

  Raises:
    CryptoError: Decryption failed, or the plaintext is not valid UTF-8.
  """
  try:
    return decrypt(value, key).decode()
  except UnicodeDecodeError as e:
    raise CryptoError('decrypted value is not valid UTF-8') from e


def decrypt_user_key(protected_key: str, master_key: bytes) -> SymmetricKey:
  """Unwrap the account's user key with the master key.

  Type 2 uses the stretched master key; legacy type 0 uses the master key directly.

  Args:
    protected_key: The protected user key from the server.
    master_key: The master key.

  Returns:
    The user key.

  Raises:
    CryptoError: Wrong master key (wrong password) or malformed key.
  """
  enc = EncString.parse(protected_key)
  wrapping = SymmetricKey.stretch(master_key) if enc.type == EncStringType.AES_CBC256_HMAC_SHA256_B64 else SymmetricKey(master_key)
  return SymmetricKey.from_bytes(decrypt(enc, wrapping))


def load_private_key(encrypted_private_key: str, user_key: SymmetricKey) -> RSAPrivateKey:
  """Decrypt the account's RSA private key (PKCS#8 DER).

  Args:
    encrypted_private_key: The encrypted private key from the server.
    user_key: The user key.

  Returns:
    The private key.

  Raises:
    CryptoError: Decryption failed, or the result is not an RSA private key.
  """
  try:
    key = serialization.load_der_private_key(decrypt(encrypted_private_key, user_key), password=None)
  except (ValueError, TypeError, UnsupportedAlgorithm) as e:
    raise CryptoError('account private key cannot be loaded') from e
  if not isinstance(key, rsa.RSAPrivateKey):
    raise CryptoError('account private key is not RSA')
  return key


def rsa_decrypt(value: EncString | str, private_key: RSAPrivateKey) -> bytes:
  """Decrypt an RSA-OAEP encrypted string (types 3 to 6).

  Args:
    value: The encrypted string, parsed or as text.
    private_key: The RSA private key.

  Returns:
    The plaintext bytes.

  Raises:
    CryptoError: Not an RSA format, or decryption failed.
  """
  enc = EncString.parse(value) if isinstance(value, str) else value
  if enc.type not in _RSA_TYPES:
    raise CryptoError(f'EncString type {enc.type.value} is not RSA')
  sha1 = enc.type in {EncStringType.RSA2048_OAEP_SHA1_B64, EncStringType.RSA2048_OAEP_SHA1_HMAC_SHA256_B64}
  algo: hashes.HashAlgorithm = hashes.SHA1() if sha1 else hashes.SHA256()  # noqa: S303 - mandated by the vault format
  try:
    return private_key.decrypt(enc.data, asym_padding.OAEP(mgf=asym_padding.MGF1(algorithm=algo), algorithm=algo, label=None))
  except ValueError as e:
    raise CryptoError('RSA decryption failed') from e


def rsa_encrypt(plaintext: bytes, public_key: rsa.RSAPublicKey) -> EncString:
  """Encrypt with RSA-OAEP-SHA1 (type 4), as the official apps do for shared keys.

  Args:
    plaintext: The data, for example an organization key.
    public_key: The recipient's RSA public key.

  Returns:
    The encrypted string.
  """
  algo = hashes.SHA1()  # noqa: S303 - mandated by the vault format
  data = public_key.encrypt(plaintext, asym_padding.OAEP(mgf=asym_padding.MGF1(algorithm=algo), algorithm=algo, label=None))
  return EncString(EncStringType.RSA2048_OAEP_SHA1_B64, data)


def generate_key_pair(user_key: SymmetricKey) -> tuple[str, str]:
  """Create an RSA-2048 key pair for an account or organization.

  Args:
    user_key: The key that protects the private key.

  Returns:
    ``(public_key, encrypted_private_key)``: the base64 SPKI public key and the private key encrypted with
    ``user_key``.
  """
  private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
  public_der = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
  private_der = private.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
  return base64.b64encode(public_der).decode(), str(encrypt(private_der, user_key))


def encrypt_buffer(data: bytes, key: SymmetricKey) -> bytes:
  """Encrypt binary data (attachments) into the vault's encrypted-file format: ``type | iv | mac | ciphertext``.

  Args:
    data: The file content.
    key: A key with MAC part.

  Returns:
    The encrypted buffer.
  """
  enc = encrypt(data, key)
  if enc.iv is None or enc.mac is None:  # pragma: no cover - encrypt() always sets both
    raise CryptoError('internal: missing iv/mac')
  return bytes([enc.type.value]) + enc.iv + enc.mac + enc.data


def decrypt_buffer(buffer: bytes, key: SymmetricKey) -> bytes:
  """Decrypt a buffer in the vault's encrypted-file format (type 2 only).

  Args:
    buffer: The encrypted buffer.
    key: The key.

  Returns:
    The plaintext bytes.

  Raises:
    CryptoError: Malformed buffer, unsupported type, wrong key or tampered data.
  """
  header = 1 + IV_SIZE + MAC_SIZE
  if len(buffer) < header + 16 or buffer[0] != EncStringType.AES_CBC256_HMAC_SHA256_B64:
    raise CryptoError('malformed or unsupported encrypted buffer')
  iv, mac, data = buffer[1 : 1 + IV_SIZE], buffer[1 + IV_SIZE : header], buffer[header:]
  return decrypt(EncString(EncStringType.AES_CBC256_HMAC_SHA256_B64, data, iv, mac), key)


def uri_checksum(uri: str) -> str:
  """The checksum the official apps store (encrypted) next to each login URI.

  Args:
    uri: The URI.

  Returns:
    base64(SHA-256(uri)).
  """
  return base64.b64encode(hashlib.sha256(uri.encode()).digest()).decode()


def ssh_public_key_and_fingerprint(private_key: str) -> tuple[str, str]:
  """Derive the public key and fingerprint of an SSH private key.

  Args:
    private_key: The private key in OpenSSH or PEM format, unencrypted.

  Returns:
    ``(public_key, fingerprint)``: the OpenSSH public key line and the ``SHA256:...`` fingerprint.

  Raises:
    CryptoError: The key cannot be parsed (encrypted or unsupported format), or is of a type SSH does not use.
  """
  try:
    key = serialization.load_ssh_private_key(private_key.encode(), password=None)
  except (ValueError, TypeError, UnsupportedAlgorithm):
    try:
      key = serialization.load_pem_private_key(private_key.encode(), password=None)  # type: ignore[assignment]
    except (ValueError, TypeError, UnsupportedAlgorithm) as e:
      raise CryptoError('cannot parse SSH private key (encrypted or unsupported format)') from e
  try:
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
  except (ValueError, TypeError, UnsupportedAlgorithm) as e:  # for example X448/X25519, which SSH does not use
    raise CryptoError('this key type cannot be used as an SSH key') from e
  blob = base64.b64decode(public.split()[1])
  fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
  return public.decode(), fingerprint


def load_public_key(public_key_b64: str) -> rsa.RSAPublicKey:
  """Load an RSA public key as the server stores it.

  Args:
    public_key_b64: The base64 SPKI (DER) public key.

  Returns:
    The public key.

  Raises:
    CryptoError: Not valid, not an RSA key, or shorter than 2048 bits (the size of every account key the
      official apps and this library create): a shorter key would make whatever is encrypted to it easy to break.
  """
  try:
    key = serialization.load_der_public_key(base64.b64decode(public_key_b64))
  except ValueError as e:
    raise CryptoError('invalid public key') from e
  if not isinstance(key, rsa.RSAPublicKey):
    raise CryptoError('public key is not RSA')
  if key.key_size < MIN_RSA_KEY_BITS:
    raise CryptoError(f'public key has only {key.key_size} bits; at least {MIN_RSA_KEY_BITS} are required')
  return key
