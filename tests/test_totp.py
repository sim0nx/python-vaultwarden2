# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""TOTP codes from stored seeds (no server)."""

from __future__ import annotations

import base64
from datetime import UTC, datetime

import pytest

from vaultwarden2 import TotpError
from vaultwarden2.models import Login
from vaultwarden2.totp import parse_totp, totp_code

# RFC 6238 appendix B: secrets are the ASCII strings below, codes have 8 digits.
SECRETS = {
  'SHA1': b'12345678901234567890',
  'SHA256': b'12345678901234567890123456789012',
  'SHA512': b'1234567890123456789012345678901234567890123456789012345678901234',
}
VECTORS = [
  (59, '94287082', '46119246', '90693936'),
  (1111111109, '07081804', '68084774', '25091201'),
  (1111111111, '14050471', '67062674', '99943326'),
  (1234567890, '89005924', '91819424', '93441116'),
  (2000000000, '69279037', '90698825', '38618901'),
  (20000000000, '65353130', '77737706', '47863826'),
]


def b32(secret: bytes) -> str:
  return base64.b32encode(secret).decode().rstrip('=')


@pytest.mark.parametrize(('at', 'sha1', 'sha256', 'sha512'), VECTORS)
def test_rfc6238_vectors(at: int, sha1: str, sha256: str, sha512: str) -> None:
  for algorithm, expected in (('SHA1', sha1), ('SHA256', sha256), ('SHA512', sha512)):
    seed = f'otpauth://totp/Example:alice?secret={b32(SECRETS[algorithm])}&algorithm={algorithm}&digits=8&period=30'
    assert totp_code(seed, at).code == expected, algorithm


def test_plain_base32_seed_is_forgiving() -> None:
  secret = b32(SECRETS['SHA1'])
  spaced = ' '.join(secret[i : i + 4] for i in range(0, len(secret), 4)).lower()
  assert totp_code(spaced, 59).code == totp_code(secret, 59).code == '287082'  # 6 digits by default


def test_otpauth_details() -> None:
  spec = parse_totp('otpauth://totp/ACME%20Co:bob@example.org?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&period=60&digits=7')
  assert (spec.kind, spec.algorithm, spec.digits, spec.period) == ('totp', 'SHA1', 7, 60)
  assert (spec.issuer, spec.account) == ('ACME Co', 'bob@example.org')
  assert 'JBSW' not in repr(spec)


def test_remaining_and_valid_until() -> None:
  code = totp_code('JBSWY3DPEHPK3PXP', 1_000_000_010.5)
  assert (code.period, code.remaining) == (30, 10)  # window 999999990..1000000020
  assert code.valid_until == datetime.fromtimestamp(1_000_000_020, UTC)
  assert str(code) == code.code
  assert totp_code('JBSWY3DPEHPK3PXP', datetime.fromtimestamp(1_000_000_010.5, UTC)) == code


def test_steam_guard() -> None:
  code = totp_code('steam://' + b32(SECRETS['SHA1']), 59)
  assert len(code.code) == 5
  assert set(code.code) <= set('23456789BCDFGHJKMNPQRTVWXY')
  assert code.code == totp_code('steam://' + b32(SECRETS['SHA1']), 31).code  # same 30 s window


# Test vectors of the official SDK (bitwarden/sdk-internal crates/bitwarden-vault/src/totp.rs, 2023-01-01T00:00:00Z):
# the library must give the same code as the official apps, including for sloppy seeds.
SDK_AT = datetime(2023, 1, 1, tzinfo=UTC)
SDK_VECTORS = [
  ('WQIQ25BRKZYCJVYP', '194506'),
  ('wqiq25brkzycjvyp', '194506'),
  ('PIUDISEQYA', '829846'),
  ('PIUDISEQYA======', '829846'),
  ('PIUD1IS!EQYA=', '829846'),
  ('steam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ', '7W6CJ'),
  ('StEam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ', '7W6CJ'),
  ('steam://ABCD123', 'N26DF'),
  ('ddfdf', '932653'),
  ('HJSGFJHDFDJDJKSDFD', '000034'),
  ('xvdsfasdfasdasdghsgsdfg', '403786'),
  ('KAKFJWOSFJ12NWL', '093430'),
  ('otpauth://totp/test-account?secret=WQIQ25BRKZYCJVYP', '194506'),
]


@pytest.mark.parametrize(('seed', 'expected'), SDK_VECTORS)
def test_official_sdk_vectors(seed: str, expected: str) -> None:
  assert totp_code(seed, SDK_AT).code == expected


def test_lenient_parameters_as_in_official_apps() -> None:
  base = 'otpauth://totp/x?secret=WQIQ25BRKZYCJVYP'
  assert parse_totp(base + '&algorithm=MD5').algorithm == 'SHA1'  # unknown algorithm -> SHA-1
  assert parse_totp(base + '&digits=11').digits == 10  # clamped to 0-10
  assert parse_totp(base + '&digits=abc').digits == 6  # not a number -> default
  assert parse_totp(base + '&period=0').period == 1  # at least 1
  assert totp_code(base + '&algorithm=MD5', SDK_AT) == totp_code(base, SDK_AT)


@pytest.mark.parametrize(
  ('seed', 'message'),
  [
    ('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1', 'HOTP'),
    ('otpauth://totp/x', 'no secret'),
    ('otpauth://totp/x?issuer=y', 'no secret'),
  ],
)
def test_refused_seeds(seed: str, message: str) -> None:
  with pytest.raises(TotpError, match=message) as exc:
    parse_totp(seed)
  assert 'JBSWY3DPEHPK3PXP' not in str(exc.value)


def test_naive_datetime_refused() -> None:
  with pytest.raises(TotpError, match='time zone'):
    totp_code('JBSWY3DPEHPK3PXP', datetime(2026, 1, 1))  # noqa: DTZ001


def test_login_helpers() -> None:
  assert not Login().has_totp
  assert not Login(totp='  ').has_totp
  with pytest.raises(TotpError, match='no TOTP seed'):
    Login().totp_code()
  login = Login(totp='otpauth://totp/x?secret=JBSWY3DPEHPK3PXP')
  assert login.has_totp
  assert login.totp_code(59) == totp_code('JBSWY3DPEHPK3PXP', 59)
  assert len(login.totp_code().code) == 6
