# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Time-based one-time passwords (RFC 6238) from the seeds stored in login items.

Accepted seeds, as in the official apps:

* a plain base32 secret (any case, spaces allowed): SHA-1, 6 digits, 30 seconds
* ``otpauth://totp/...?secret=...`` with optional ``algorithm`` (SHA1/SHA256/SHA512), ``digits`` and ``period``
* ``steam://<secret>``: Steam Guard codes (5 characters)

Parsing follows the official apps, so every seed gives the same code as there (checked against their SDK's
test vectors). The one difference: counter-based ``otpauth://hotp`` seeds are refused, because a
time-based code for them would never be valid.
Secrets and codes are never logged; secrets are hidden from ``repr()``.
"""

from __future__ import annotations

import hmac
import math
import struct
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import parse_qs, unquote, urlsplit

from vaultwarden2._compat import override
from vaultwarden2.errors import TotpError

Algorithm = Literal['SHA1', 'SHA256', 'SHA512']
_DIGESTS = {'SHA1': 'sha1', 'SHA256': 'sha256', 'SHA512': 'sha512'}
_ALGORITHMS: dict[str, Algorithm] = {'SHA1': 'SHA1', 'SHA256': 'SHA256', 'SHA512': 'SHA512'}
_STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY'
_STEAM_DIGITS = 5
_BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'


@dataclass(frozen=True, slots=True, kw_only=True)
class TotpSpec:
  """A parsed TOTP seed. The secret never appears in ``repr()``.

  Attributes:
    secret: The decoded secret.
    kind: ``'totp'`` for standard codes, ``'steam'`` for Steam Guard codes.
    algorithm: The HMAC hash: ``'SHA1'``, ``'SHA256'`` or ``'SHA512'``.
    digits: Code length (5 for Steam).
    period: Seconds each code is valid.
    issuer: The issuer from an ``otpauth://`` URI, if any.
    account: The account name from an ``otpauth://`` URI, if any.
  """

  secret: bytes = field(repr=False)
  kind: Literal['totp', 'steam'] = 'totp'
  algorithm: Algorithm = 'SHA1'
  digits: int = 6
  period: int = 30
  issuer: str | None = None
  account: str | None = None


@dataclass(frozen=True, slots=True)
class TotpCode:
  """A one-time code and how long it stays valid. ``str(code)`` is the code itself.

  Attributes:
    code: The code, for example ``'492039'``.
    period: Seconds each code is valid.
    remaining: Whole seconds until the next code (1 to ``period``).
    valid_until: When the code expires (UTC).
  """

  code: str
  period: int
  remaining: int
  valid_until: datetime

  @override
  def __str__(self) -> str:
    """The code itself, so ``f'{code}'`` prints it.

    Returns:
      The code.
    """
    return self.code


def _b32decode(text: str) -> bytes:
  """Decode a base32 secret the way the official apps do: characters outside the base32 alphabet are ignored.

  Args:
    text: The secret.

  Returns:
    The decoded bytes (only whole bytes; leftover bits are dropped).
  """
  bits = ''.join(f'{_BASE32.index(c):05b}' for c in text.upper() if c in _BASE32)
  return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits) - len(bits) % 8, 8))


def _int_param(params: dict[str, list[str]], name: str, default: int) -> int:
  """Read an integer parameter of an ``otpauth://`` URI.

  Args:
    params: The parsed query parameters (lowercase names).
    name: The parameter name.
    default: The value when absent or not a number (as in the official apps).

  Returns:
    The value.
  """
  values = params.get(name)
  try:
    return int(values[0]) if values else default
  except ValueError:
    return default


def parse_totp(seed: str) -> TotpSpec:
  """Parse a TOTP seed, with the same rules as the official apps.

  Characters outside the base32 alphabet are ignored, ``digits`` is limited to 0-10, ``period`` is at least
  1 and an unknown ``algorithm`` falls back to SHA-1, so every seed the official apps accept gives the same
  code here. Unlike them, counter-based ``otpauth://hotp`` seeds are refused: a time-based code for them
  would never be valid.

  Args:
    seed: A base32 secret, an ``otpauth://totp/...`` URI or a ``steam://...`` seed.

  Returns:
    The parsed seed.

  Raises:
    TotpError: An ``otpauth://hotp`` seed, or an ``otpauth://`` URI that is malformed or has no secret.
  """
  seed = seed.strip()
  lowered = seed.lower()
  if lowered.startswith('steam://'):
    return TotpSpec(secret=_b32decode(seed[len('steam://') :]), kind='steam', digits=_STEAM_DIGITS)
  if lowered.startswith('otpauth://'):
    try:
      parts = urlsplit(seed)
    except ValueError as e:
      raise TotpError('invalid otpauth URI') from e
    if parts.netloc.lower() == 'hotp':
      raise TotpError('counter-based (HOTP) seeds are not supported')
    params = {k.lower(): v for k, v in parse_qs(parts.query).items()}
    if not params.get('secret'):
      raise TotpError('otpauth URI has no secret')
    algorithm = params.get('algorithm', ['SHA1'])[0].upper()
    label = unquote(parts.path.lstrip('/'))
    label_issuer, _, account = label.partition(':') if ':' in label else ('', '', label)
    return TotpSpec(
      secret=_b32decode(params['secret'][0]),
      algorithm=_ALGORITHMS.get(algorithm, 'SHA1'),
      digits=min(max(_int_param(params, 'digits', 6), 0), 10),
      period=max(_int_param(params, 'period', 30), 1),
      issuer=(params.get('issuer') or [label_issuer.strip()])[0] or None,
      account=account.strip() or None,
    )
  return TotpSpec(secret=_b32decode(seed))


def _timestamp(at: datetime | float | None) -> float:
  """Turn the ``at`` argument into a Unix timestamp.

  Args:
    at: A timezone-aware datetime, a Unix timestamp, or None for now.

  Returns:
    The timestamp.

  Raises:
    TotpError: A naive datetime (without time zone) was given.
  """
  if at is None:
    return time.time()
  if isinstance(at, datetime):
    if at.tzinfo is None:
      raise TotpError('pass an aware datetime (with time zone)')
    return at.timestamp()
  return float(at)


def totp_code(seed: str | TotpSpec, at: datetime | float | None = None) -> TotpCode:
  """Compute the one-time code for a seed.

  Args:
    seed: The seed as text (see ``parse_totp``) or an already parsed seed.
    at: The moment to compute the code for: a timezone-aware datetime or a Unix timestamp. Defaults to now.

  Returns:
    The code with its remaining validity. For a period too long to end on a representable date, ``valid_until``
    is the largest date.

  Raises:
    TotpError: The seed is malformed or unsupported, ``at`` is a naive datetime, or the time is before 1970.

  Example:
    ```python
    from vaultwarden2.totp import totp_code
    print(totp_code('otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP').code)
    ```
  """
  spec = seed if isinstance(seed, TotpSpec) else parse_totp(seed)
  now = _timestamp(at)
  counter = math.floor(now / spec.period)
  if not 0 <= counter < 2**64:
    raise TotpError('time out of range for a TOTP code (before 1970 or too far in the future)')
  digest = hmac.digest(spec.secret, struct.pack('>Q', counter), _DIGESTS[spec.algorithm])
  offset = digest[-1] & 0x0F
  value = struct.unpack('>I', digest[offset : offset + 4])[0] & 0x7FFFFFFF
  if spec.kind == 'steam':
    chars = []
    for _ in range(_STEAM_DIGITS):
      value, index = divmod(value, len(_STEAM_ALPHABET))
      chars.append(_STEAM_ALPHABET[index])
    code = ''.join(chars)
  else:
    code = str(value % 10**spec.digits).zfill(spec.digits)
  end = (counter + 1) * spec.period
  try:
    valid_until = datetime.fromtimestamp(end, UTC)
  except (OverflowError, ValueError, OSError):  # a huge period from the seed: the code itself is still right
    valid_until = datetime.max.replace(tzinfo=UTC)
  return TotpCode(code=code, period=spec.period, remaining=max(1, math.ceil(end - now)), valid_until=valid_until)
