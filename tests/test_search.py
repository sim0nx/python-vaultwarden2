# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Local search and URI matching (no server)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from vaultwarden2 import search as s
from vaultwarden2.models import Cipher, CipherType, CustomField, FieldType, Login, LoginUri, Profile, UriMatch, Vault

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def login(id_: str, *uris: str | LoginUri, name: str = 'item', username: str | None = None, **kw: object) -> Cipher:
  parsed = tuple(u if isinstance(u, LoginUri) else LoginUri(uri=u) for u in uris)
  return Cipher(id=id_, type=CipherType.LOGIN, name=name, login=Login(username=username, password='secret-pw', uris=parsed), **kw)  # type: ignore[arg-type]


def test_search_fields_and_secrets() -> None:
  items = [
    login('a', 'https://github.com', name='GitHub'),
    login('b', name='Mail', username='alice@corp'),
    Cipher(id='c', type=CipherType.SECURE_NOTE, name='Wifi', notes='SSID: home'),
    Cipher(id='d', type=CipherType.SECURE_NOTE, name='x', fields=(CustomField(name='Recovery', value='hidden-value', type=FieldType.HIDDEN),)),
  ]
  assert [c.id for c in s.search(items, 'git')] == ['a']
  assert [c.id for c in s.search(items, 'ALICE')] == ['b']
  assert [c.id for c in s.search(items, 'ssid')] == ['c']
  assert [c.id for c in s.search(items, 'recovery')] == ['d']
  assert s.search(items, 'secret-pw') == []  # passwords are never searched
  assert s.search(items, 'hidden-value') == []


def test_archived_and_deleted_skipped_by_default() -> None:
  items = [login('live', name='app'), login('arch', name='app', archived_date=T0), login('del', name='app', deleted_date=T0)]
  assert [c.id for c in s.search(items, 'app')] == ['live']
  assert [c.id for c in s.search(items, 'app', include_archived=True, include_deleted=True)] == ['live', 'arch', 'del']


def test_host_mode_matches_exact_host_only() -> None:
  items = [
    login('exact', 'https://login.example.com/x'),
    login('base', 'https://example.com'),
    login('other', 'https://a.login.example.com'),
    login('noscheme', 'login.example.com'),
  ]
  assert [c.id for c in s.find_by_uri(items, 'https://login.example.com/sign-in')] == ['exact', 'noscheme']
  assert [c.id for c in s.find_by_uri(items, 'login.example.com')] == ['exact', 'noscheme']
  assert s.find_by_uri(items, 'https://login.example.com:8443') == []  # port is part of the host


@pytest.mark.parametrize(
  ('stored', 'match', 'url', 'hit'),
  [
    ('https://example.co.uk', None, 'https://login.example.co.uk/a', True),  # base domain (PSL)
    ('https://example.co.uk', None, 'https://other.co.uk', False),
    ('https://example.com', UriMatch.HOST, 'https://login.example.com', False),
    ('https://example.com:8080', UriMatch.HOST, 'https://example.com:8080/x', True),
    ('https://example.com/app', UriMatch.STARTS_WITH, 'https://example.com/app/login', True),
    ('https://example.com/app', UriMatch.STARTS_WITH, 'https://example.com/other', False),
    ('https://example.com/a', UriMatch.EXACT, 'https://example.com/a', True),
    ('https://example.com/a', UriMatch.EXACT, 'https://example.com/a/', False),
    (r'^https://(www\.)?example\.com/', UriMatch.REGEX, 'https://www.example.com/x', True),
    ('[invalid regex', UriMatch.REGEX, 'https://example.com', False),
    ('https://example.com', UriMatch.NEVER, 'https://example.com', False),
    ('https://192.168.1.10', None, 'https://192.168.1.10/admin', True),
    ('https://192.168.1.10', None, 'https://10.1.1.10', False),
  ],
)
def test_autofill_mode_rules(stored: str, match: UriMatch | None, url: str, *, hit: bool) -> None:
  items = [login('x', LoginUri(uri=stored, match=match))]
  assert bool(s.find_by_uri(items, url, mode='autofill')) == hit


def test_base_domain_without_psl_falls_back_to_host(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
  s._psl.cache_clear()  # noqa: SLF001
  monkeypatch.setitem(__import__('sys').modules, 'publicsuffixlist', None)
  try:
    assert s.base_domain('login.example.co.uk') == 'login.example.co.uk'
    assert 'psl' in caplog.text
  finally:
    s._psl.cache_clear()  # noqa: SLF001


def test_vault_get() -> None:
  vault = Vault(profile=Profile(id='u', email='a@b.c'), ciphers=(login('a'), login('b')))
  assert vault.get('b') is vault.ciphers[1]
  assert vault.get('nope') is None
