# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Write operations against a real vaultwarden (docker compose up -d). Skipped when no server is reachable."""

from __future__ import annotations

import uuid
from dataclasses import replace
from typing import TYPE_CHECKING

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from vaultwarden2 import ApiError, AsyncVaultwardenClient, ConflictError, VaultwardenClient, VaultwardenError
from vaultwarden2.crypto import KdfParams
from vaultwarden2.models import Cipher, CipherType, Login, LoginUri, UriMatch
from vaultwarden2.totp import totp_code

if TYPE_CHECKING:
  from collections.abc import Iterator

  from conftest import Connect

pytestmark = pytest.mark.integration

PASSWORD = 'correct horse battery staple'


@pytest.fixture
def vw(connect: Connect) -> Iterator[VaultwardenClient]:
  """A logged-in client for a fresh, empty account."""
  email = f'it-{uuid.uuid4().hex[:12]}@example.org'
  with connect() as client:
    client.register(email, PASSWORD, kdf=KdfParams.pbkdf2(100_000))
    client.login_password(email, PASSWORD)
    yield client


def test_create_login_helper_and_read_back(vw: VaultwardenClient) -> None:
  work = vw.create_folder('Work')
  item = vw.create_login(
    'GitHub',
    username='alice',
    password='s3cr3t',
    uris=['https://github.com', LoginUri(uri='https://gist.github.com', match=UriMatch.HOST)],
    totp='otpauth://totp/x?secret=JBSWY3DPEHPK3PXP',
    notes='n',
    folder='Work',
    favorite=True,
    fields={'recovery': 'abcd'},
  )
  assert item.id
  fresh = vw.get_cipher(item.id)
  assert fresh.folder_id == work.id
  assert fresh.favorite
  assert fresh.login is not None
  assert (fresh.login.username, fresh.login.password, fresh.login.totp) == ('alice', 's3cr3t', 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP')
  assert [(u.uri, u.match) for u in fresh.login.uris] == [('https://github.com', None), ('https://gist.github.com', UriMatch.HOST)]
  assert [(f.name, f.value) for f in fresh.fields] == [('recovery', 'abcd')]
  assert fresh.login.has_totp
  assert fresh.login.totp_code(59) == totp_code('JBSWY3DPEHPK3PXP', 59)  # seed survived the round trip


def test_other_item_types(vw: VaultwardenClient) -> None:
  note = vw.create_note('Wifi', 'SSID: home')
  card = vw.create_card('Visa', cardholder_name='Alice', number='4111111111111111', exp_month='12', exp_year='2030', code='123')
  ident = vw.create_identity('Me', first_name='Alice', last_name='Doe', email='alice@example.org')
  private = ed25519.Ed25519PrivateKey.generate()
  pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()).decode()
  ssh = vw.create_ssh_key('Deploy key', private_key=pem)
  by_id = {c.id: c for c in vw.sync().ciphers}
  assert by_id[note.id].notes == 'SSID: home'
  assert by_id[card.id].card is not None
  assert by_id[card.id].card.number == '4111111111111111'  # type: ignore[union-attr]
  assert by_id[ident.id].identity is not None
  assert by_id[ident.id].identity.last_name == 'Doe'  # type: ignore[union-attr]
  assert by_id[ssh.id].ssh_key is not None
  assert by_id[ssh.id].ssh_key.public_key.startswith('ssh-ed25519 ')  # type: ignore[union-attr]
  assert by_id[ssh.id].ssh_key.key_fingerprint.startswith('SHA256:')  # type: ignore[union-attr]


def test_low_level_create_and_update(vw: VaultwardenClient) -> None:
  item = vw.create_cipher(Cipher(type=CipherType.LOGIN, name='Low', login=Login(username='u', password='p1')))
  item = vw.update_cipher(replace(item, notes='changed', name='Low 2'))
  assert (item.name, item.notes) == ('Low 2', 'changed')
  assert vw.get_cipher(item.id).notes == 'changed'


def test_set_password_keeps_history(vw: VaultwardenClient) -> None:
  item = vw.create_login('Site', username='u', password='p1')
  item = vw.set_password(item, 'p2')
  item = vw.set_password(item.id, 'p3')
  fresh = vw.get_cipher(item.id)
  assert fresh.login is not None
  assert fresh.login.password == 'p3'
  assert fresh.login.password_revision_date is not None
  assert [p.password for p in fresh.password_history] == ['p2', 'p1']


def test_stale_copy_merges_without_losing_server_changes(vw: VaultwardenClient) -> None:
  stale = vw.create_login('Site', password='p1')
  vw.rename(stale, 'renamed elsewhere')  # someone else changes the name
  merged = vw.update_cipher(replace(stale, notes='from an old copy'))  # we change only the notes
  assert (merged.name, merged.notes) == ('renamed elsewhere', 'from an old copy')
  assert vw.get_cipher(stale.id).name == 'renamed elsewhere'


def test_conflicting_change_is_refused(vw: VaultwardenClient) -> None:
  stale = vw.create_login('Site', password='p1')
  vw.rename(stale, 'theirs')
  with pytest.raises(ConflictError, match='name'):
    vw.update_cipher(replace(stale, name='mine'))
  assert vw.get_cipher(stale.id).name == 'theirs'


def test_strict_refuses_any_server_change(vw: VaultwardenClient) -> None:
  stale = vw.create_login('Site', password='p1')
  vw.rename(stale, 'theirs')
  with pytest.raises(ConflictError, match='strict'):
    vw.update_cipher(replace(stale, notes='mine'), strict=True)
  fresh = vw.get_cipher(stale.id)
  assert fresh.notes is None
  assert vw.update_cipher(replace(fresh, notes='mine'), strict=True).notes == 'mine'


def test_update_without_changes_sends_nothing(vw: VaultwardenClient) -> None:
  item = vw.create_login('Site', password='p1')
  before = vw.get_cipher(item.id).raw['revisionDate']
  assert vw.update_cipher(item).raw['revisionDate'] == before


def test_rename_move_favorite(vw: VaultwardenClient) -> None:
  a, b = vw.create_folder('A'), vw.create_folder('B')
  item = vw.create_note('Note', 'x', folder=a)
  assert vw.rename(item, 'Renamed').name == 'Renamed'
  assert vw.move(item, 'B').folder_id == b.id
  assert vw.move(item, None).folder_id is None
  assert vw.set_favorite(item).favorite
  assert not vw.set_favorite(item, favorite=False).favorite
  assert vw.get_cipher(item.id).name == 'Renamed'


def test_trash_restore_delete(vw: VaultwardenClient) -> None:
  item = vw.create_note('Temp', 'x')
  vw.trash(item)
  assert vw.get_cipher(item.id).is_deleted
  assert not vw.restore(item).is_deleted
  vw.delete(item)
  with pytest.raises(ApiError):
    vw.get_cipher(item.id)


def test_folders(vw: VaultwardenClient) -> None:
  folder = vw.create_folder('Old')
  item = vw.create_note('In folder', 'x', folder=folder)
  assert vw.rename_folder('Old', 'New').name == 'New'
  assert [f.name for f in vw.folders()] == ['New']
  vw.delete_folder(folder)
  assert vw.folders() == []
  assert vw.get_cipher(item.id).folder_id is None
  with pytest.raises(VaultwardenError, match='not found'):
    vw.create_note('x', 'y', folder='does not exist')


def test_nested_folders_are_names_only(vw: VaultwardenClient) -> None:
  # the server keeps folders flat; clients nest them by '/' in the name (documented in the writing guide)
  work = vw.create_folder('Work')
  clients = vw.create_folder('Work/Clients')
  item = vw.create_login('ACME portal', folder='Work/Clients')
  assert vw.get_cipher(item.id).folder_id == clients.id
  vw.rename_folder(work, 'Job')
  vw.delete_folder('Job')
  assert [f.name for f in vw.folders()] == ['Work/Clients']  # the sub-folder is untouched
  assert vw.get_cipher(item.id).folder_id == clients.id


def test_attachments(vw: VaultwardenClient) -> None:
  item = vw.create_note('With file', 'x')
  payload = bytes(range(256)) * 100
  item = vw.add_attachment(item, 'data.bin', payload)
  assert [(a.file_name, a.size is not None) for a in item.attachments] == [('data.bin', True)]
  attachment = item.attachments[0]
  assert vw.download_attachment(item, attachment) == payload
  # updating the item keeps the attachment
  item = vw.rename(item, 'Still with file')
  assert len(vw.get_cipher(item.id).attachments) == 1
  vw.delete_attachment(item, attachment)
  assert vw.get_cipher(item.id).attachments == ()


@pytest.mark.anyio
async def test_async_write_path(vw_url: str) -> None:
  email = f'it-{uuid.uuid4().hex[:12]}@example.org'
  async with AsyncVaultwardenClient(vw_url) as vw:
    await vw.register(email, PASSWORD, kdf=KdfParams.pbkdf2(100_000))
    await vw.login_password(email, PASSWORD)
    item = await vw.create_login('Async', password='a1', folder=await vw.create_folder('F'))
    item = await vw.set_password(item, 'a2')
    data = await vw.download_attachment(await vw.add_attachment(item, 'f.txt', b'hello'), (await vw.get_cipher(item.id)).attachments[0])
    assert data == b'hello'
    assert [p.password for p in (await vw.get_cipher(item.id)).password_history] == ['a1']
