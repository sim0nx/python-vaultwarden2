# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Search, archive, bulk operations and item keys against a real vaultwarden, for both clients."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

import pytest

from vaultwarden2 import UnsafeWriteError
from vaultwarden2.crypto import KdfParams
from vaultwarden2.dump import Argon2Params, load_dump
from vaultwarden2.models import LoginUri, UriMatch

if TYPE_CHECKING:
  from collections.abc import Iterator
  from pathlib import Path

  from conftest import Connect

  from vaultwarden2 import VaultwardenClient

pytestmark = pytest.mark.integration

PASSWORD = 'correct horse battery staple'


@pytest.fixture
def vw(connect: Connect) -> Iterator[VaultwardenClient]:
  email = f'it-{uuid.uuid4().hex[:12]}@example.org'
  with connect() as client:
    client.register(email, PASSWORD, kdf=KdfParams.pbkdf2(100_000))
    client.login_password(email, PASSWORD)
    yield client


def test_new_items_get_their_own_key(vw: VaultwardenClient) -> None:
  item = vw.create_login('Keyed', password='pw')
  assert item.raw.get('key')
  item = vw.add_attachment(item, 'f.txt', b'data')
  assert vw.download_attachment(item, item.attachments[0]) == b'data'
  login = vw.set_password(item, 'pw2').login
  assert login is not None
  assert login.password == 'pw2'


def test_search_and_find_by_uri(vw: VaultwardenClient) -> None:
  gh = vw.create_login('GitHub', username='alice', uris=['https://github.com'])
  enterprise = vw.create_login('GitHub Enterprise', uris=['https://git.corp.example.co.uk'])
  wiki = vw.create_login('Wiki', uris=[LoginUri(uri='https://example.co.uk', match=UriMatch.DOMAIN)])
  assert {c.name for c in vw.search('github')} == {'GitHub', 'GitHub Enterprise'}
  assert [c.id for c in vw.find_by_uri('https://github.com/login')] == [gh.id]
  assert vw.find_by_uri('https://wiki.example.co.uk') == []  # host mode: exact host only
  # autofill mode: default rule is base domain, so every *.example.co.uk item matches
  assert {c.id for c in vw.find_by_uri('https://wiki.example.co.uk', mode='autofill')} == {wiki.id, enterprise.id}
  vault = vw.sync()
  assert vault.get(gh.id) is not None


def test_archive_hidden_by_default_but_kept_in_backups(vw: VaultwardenClient, tmp_path: Path) -> None:
  keep = vw.create_note('Visible', 'x')
  old = vw.create_note('Old stuff', 'y')
  assert vw.archive(old).is_archived
  assert [c.id for c in vw.sync().ciphers] == [keep.id]
  assert {c.id for c in vw.sync(include_archived=True).ciphers} == {keep.id, old.id}
  assert [c.id for c in vw.ciphers()] == [keep.id]
  assert vw.search('old') == []
  assert [c.id for c in vw.search('old', include_archived=True)] == [old.id]

  vw.dump_vault(tmp_path / 'v.vwdump', 'pass', argon2=Argon2Params(time_cost=1, memory_kib=8192, lanes=1))
  assert {i['name'] for i in load_dump(tmp_path / 'v.vwdump', 'pass')['items']} == {'Visible', 'Old stuff'}

  assert not vw.unarchive(old).is_archived


def test_bulk_operations(vw: VaultwardenClient) -> None:
  items = [vw.create_note(f'n{i}', 'x') for i in range(3)]
  folder = vw.create_folder('Bulk')
  vw.move_many(items, folder)
  assert {vw.get_cipher(i.id).folder_id for i in items} == {folder.id}
  vw.archive_many(items[:2])
  assert [c.id for c in vw.sync().ciphers] == [items[2].id]
  vw.unarchive_many(items[:2])
  vw.trash_many(items)
  assert all(vw.get_cipher(i.id).is_deleted for i in items)
  vw.restore_many(items)
  assert not any(vw.get_cipher(i.id).is_deleted for i in items)


def test_bulk_operations_validate_everything_first(vw: VaultwardenClient) -> None:
  a, b = vw.create_note('a', 'x'), vw.create_note('b', 'x')
  vw.trash(b)
  with pytest.raises(UnsafeWriteError, match='already in the trash'):
    vw.trash_many([a, b])
  assert not vw.get_cipher(a.id).is_deleted  # nothing was changed
  with pytest.raises(UnsafeWriteError, match='not found'):
    vw.restore_many([b.id, 'no-such-item'])
  assert vw.get_cipher(b.id).is_deleted
  with pytest.raises(UnsafeWriteError, match='twice'):
    vw.archive_many([a, a])
