# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""End-to-end tests against a real vaultwarden (docker compose up -d). Skipped when no server is reachable."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING

import pytest

from vaultwarden2 import AsyncVaultwardenClient, AuthenticationError, VaultwardenClient, crypto
from vaultwarden2.crypto import KdfParams, KdfType
from vaultwarden2.models import CipherType, FieldType

if TYPE_CHECKING:
  from conftest import Connect

pytestmark = pytest.mark.integration

PASSWORD = 'correct horse battery staple'
FAST_PBKDF2 = KdfParams.pbkdf2(100_000)


@dataclass
class Account:
  email: str
  folder_id: str
  login_id: str
  card_id: str


def _new_email() -> str:
  return f'it-{uuid.uuid4().hex[:12]}@example.org'


def _seed(vw: VaultwardenClient) -> tuple[str, str, str]:
  """Create a folder, a login and a card through the raw API, encrypted client-side with our crypto."""
  key = vw._require_keys().user_key  # noqa: SLF001 - write API comes in milestone 2

  def enc(text: str) -> str:
    return str(crypto.encrypt(text, key))

  user_id = vw.profile().id
  folder = vw.request('POST', '/api/folders', json={'name': enc('Work')})
  login = vw.request(
    'POST',
    '/api/ciphers',
    json={
      'type': 1,
      'encryptedFor': user_id,
      'name': enc('Example login'),
      'notes': enc('some notes'),
      'folderId': folder['id'],
      'favorite': True,
      'reprompt': 0,
      'login': {'username': enc('alice'), 'password': enc('s3cr3t!'), 'totp': None, 'uris': [{'uri': enc('https://example.org'), 'match': 3}]},
      'fields': [{'name': enc('pin'), 'value': enc('1234'), 'type': 1}],
    },
  )
  card = vw.request(
    'POST',
    '/api/ciphers',
    json={
      'type': 3,
      'encryptedFor': user_id,
      'name': enc('Visa'),
      'reprompt': 0,
      'card': {'cardholderName': enc('Alice'), 'number': enc('4111111111111111'), 'expMonth': enc('12'), 'expYear': enc('2030'), 'code': enc('123')},
    },
  )
  return str(folder['id']), str(login['id']), str(card['id'])


@pytest.fixture(scope='module')
def account(connect: Connect) -> Account:
  email = _new_email()
  with connect() as vw:
    vw.register(email, PASSWORD, name='Integration Test', kdf=FAST_PBKDF2)
    vw.login_password(email, PASSWORD)
    folder_id, login_id, card_id = _seed(vw)
  return Account(email, folder_id, login_id, card_id)


def test_prelogin_returns_account_kdf(connect: Connect, account: Account) -> None:
  with connect() as vw:
    assert vw.prelogin(account.email) == FAST_PBKDF2


def test_login_password_and_sync(connect: Connect, account: Account) -> None:
  with connect() as vw:
    vw.login_password(account.email.upper(), PASSWORD)  # email normalization
    assert vw.is_unlocked
    vault = vw.sync()

  assert vault.profile.email == account.email
  assert vault.undecryptable == ()
  assert [f.name for f in vault.folders] == ['Work']
  by_id = {c.id: c for c in vault.ciphers}

  login = by_id[account.login_id]
  assert login.type == CipherType.LOGIN
  assert login.name == 'Example login'
  assert login.notes == 'some notes'
  assert login.folder_id == account.folder_id
  assert login.favorite
  assert login.login is not None
  assert login.login.username == 'alice'
  assert login.login.password == 's3cr3t!'
  assert [(u.uri, u.match) for u in login.login.uris] == [('https://example.org', 3)]
  assert [(f.name, f.value, f.type) for f in login.fields] == [('pin', '1234', FieldType.HIDDEN)]

  card = by_id[account.card_id]
  assert card.type == CipherType.CARD
  assert card.card is not None
  assert (card.card.number, card.card.code, card.card.exp_year) == ('4111111111111111', '123', '2030')


def test_single_item_endpoints(connect: Connect, account: Account) -> None:
  with connect() as vw:
    vw.login_password(account.email, PASSWORD)
    assert vw.get_cipher(account.login_id).name == 'Example login'
    assert vw.get_folder(account.folder_id).name == 'Work'
    assert {c.id for c in vw.ciphers()} == {account.login_id, account.card_id}
    assert [f.name for f in vw.folders()] == ['Work']
    assert vw.organizations() == []
    assert vw.collections() == []
    assert vw.profile().email == account.email


def test_wrong_password_rejected(connect: Connect, account: Account) -> None:
  with connect() as vw:
    with pytest.raises(AuthenticationError):
      vw.login_password(account.email, 'wrong password')
    assert not vw.is_authenticated


def test_api_key_login_and_refresh(connect: Connect, account: Account) -> None:
  with connect() as vw:
    vw.login_password(account.email, PASSWORD)
    client_id, client_secret = vw.get_api_key(PASSWORD)
  assert client_id.startswith('user.')

  with connect() as vw:
    vw.login_api_key(client_id, client_secret, PASSWORD)
    assert vw.get_cipher(account.login_id).name == 'Example login'
    vw.refresh()
    assert len(vw.sync().ciphers) == 2

  with connect() as vw, pytest.raises(AuthenticationError):
    vw.login_api_key(client_id, client_secret, 'wrong password')


def test_argon2id_account(connect: Connect) -> None:
  email = _new_email()
  kdf = KdfParams.argon2id(iterations=2, memory=16, parallelism=1)
  with connect() as vw:
    vw.register(email, PASSWORD, kdf=kdf)
    assert vw.prelogin(email).type == KdfType.ARGON2ID
    vw.login_password(email, PASSWORD)
    assert vw.sync().ciphers == ()


@pytest.mark.anyio
async def test_async_client_login_and_sync(vw_url: str, account: Account) -> None:
  async with AsyncVaultwardenClient(vw_url) as vw:
    await vw.login_password(account.email, PASSWORD)
    vault = await vw.sync()
    assert {c.name for c in vault.ciphers} == {'Example login', 'Visa'}
    assert (await vw.get_cipher(account.login_id)).login is not None
