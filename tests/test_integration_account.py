# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Account management against a real vaultwarden, for both clients. Skipped when no server is reachable."""

from __future__ import annotations

import time
import uuid
from typing import TYPE_CHECKING

import pytest

from vaultwarden2 import AuthenticationError, CryptoError, TwoFactorRequiredError, VaultwardenError
from vaultwarden2.crypto import KdfParams, KdfType
from vaultwarden2.models import TwoFactorProvider
from vaultwarden2.totp import totp_code

if TYPE_CHECKING:
  from collections.abc import Iterator

  from conftest import Connect

  from vaultwarden2 import VaultwardenClient

pytestmark = pytest.mark.integration

PASSWORD = 'correct horse battery staple'
NEW_PASSWORD = 'tr0ub4dor & 3, but longer'


class Account:
  def __init__(self, connect: Connect) -> None:
    self.connect = connect
    self.email = f'it-{uuid.uuid4().hex[:12]}@example.org'
    self.client = connect()
    self.client.register(self.email, PASSWORD, name='Before', kdf=KdfParams.pbkdf2(100_000))
    self.client.login_password(self.email, PASSWORD)
    self.item = self.client.create_login('Keep me', username='u', password='item-secret')


@pytest.fixture
def acct(connect: Connect) -> Iterator[Account]:
  account = Account(connect)
  with account.client:
    yield account


def _fresh_login(acct: Account, email: str, password: str) -> VaultwardenClient:
  vw = acct.connect()
  vw.login_password(email, password)
  return vw


def test_verify_password(acct: Account) -> None:
  assert acct.client.verify_password(PASSWORD)
  assert not acct.client.verify_password('nope')


def test_change_master_password_keeps_vault(acct: Account) -> None:
  acct.client.change_master_password(PASSWORD, NEW_PASSWORD, hint='the long one')
  # this client continues working
  login = acct.client.get_cipher(acct.item.id).login
  assert login is not None
  assert login.password == 'item-secret'
  with acct.connect() as vw, pytest.raises(AuthenticationError):
    vw.login_password(acct.email, PASSWORD)
  with _fresh_login(acct, acct.email, NEW_PASSWORD) as vw:
    assert [c.name for c in vw.sync().ciphers] == ['Keep me']


def test_wrong_old_password_changes_nothing(acct: Account) -> None:
  with pytest.raises(VaultwardenError):
    acct.client.change_master_password('wrong', NEW_PASSWORD)
  with _fresh_login(acct, acct.email, PASSWORD) as vw:
    assert vw.is_unlocked


def test_change_kdf_to_argon2id(acct: Account) -> None:
  with pytest.raises(CryptoError):
    acct.client.change_kdf(PASSWORD, KdfParams.argon2id(memory=8))  # below vaultwarden's minimum, rejected locally
  acct.client.change_kdf(PASSWORD, KdfParams.argon2id(iterations=2, memory=16, parallelism=1))
  assert acct.client.prelogin(acct.email).type == KdfType.ARGON2ID
  with _fresh_login(acct, acct.email, PASSWORD) as vw:
    assert vw.get_cipher(acct.item.id).name == 'Keep me'


def test_change_email(acct: Account) -> None:
  new_email = f'it-{uuid.uuid4().hex[:12]}@example.org'
  acct.client.request_email_change(new_email, PASSWORD)
  acct.client.confirm_email_change(new_email, PASSWORD)  # test server has no mail: token not checked
  assert acct.client.profile().email == new_email
  with acct.connect() as vw, pytest.raises(AuthenticationError):
    vw.login_password(acct.email, PASSWORD)
  with _fresh_login(acct, new_email, PASSWORD) as vw:
    login = vw.get_cipher(acct.item.id).login
    assert login is not None
    assert login.password == 'item-secret'


def test_totp_two_step_login_and_recovery(acct: Account) -> None:
  vw = acct.client
  assert vw.two_factor_providers() == []
  setup = vw.begin_totp_setup(PASSWORD)
  assert setup.uri.startswith('otpauth://totp/')
  assert setup.secret in setup.uri
  assert vw.two_factor_providers() == []  # nothing enabled before finishing
  recovery = vw.finish_totp_setup(setup, PASSWORD, totp_code(setup.secret).code)
  assert recovery
  assert vw.two_factor_providers() == [TwoFactorProvider.AUTHENTICATOR]

  with acct.connect() as other:
    with pytest.raises(TwoFactorRequiredError) as exc:
      other.login_password(acct.email, PASSWORD)
    assert TwoFactorProvider.AUTHENTICATOR in exc.value.providers
    with pytest.raises(AuthenticationError):
      other.login_password(acct.email, PASSWORD, two_factor_token='000000', two_factor_provider=TwoFactorProvider.AUTHENTICATOR)

  with acct.connect() as other:
    # the server never accepts a time step twice; setup used the current one, so use the next (within its +-1 drift)
    next_code = totp_code(setup.secret, at=time.time() + 30).code
    other.login_password(acct.email, PASSWORD, two_factor_token=next_code, two_factor_provider=TwoFactorProvider.AUTHENTICATOR, two_factor_remember=True)
    assert other.is_unlocked
    remember = other.two_factor_remember_token
    assert remember
    device = other.device

  # the remember token replaces the code, but only from the same device
  with acct.connect(device=device) as same_device:
    same_device.login_password(acct.email, PASSWORD, two_factor_token=remember, two_factor_provider=TwoFactorProvider.REMEMBER)
    assert same_device.is_unlocked
  with acct.connect() as other_device, pytest.raises(TwoFactorRequiredError):
    other_device.login_password(acct.email, PASSWORD, two_factor_token=remember, two_factor_provider=TwoFactorProvider.REMEMBER)

  # lost authenticator: the recovery code disables two-step login
  with acct.connect() as other:
    other.login_with_recovery_code(acct.email, PASSWORD, recovery)
    assert other.two_factor_providers() == []


def test_disable_totp(acct: Account) -> None:
  vw = acct.client
  vw.finish_totp_setup(vw.begin_totp_setup(PASSWORD), PASSWORD)  # library computes the code
  vw.disable_totp(PASSWORD)
  assert vw.two_factor_providers() == []
  with _fresh_login(acct, acct.email, PASSWORD) as other:
    assert other.is_unlocked


def test_devices_and_deauthorize(acct: Account) -> None:
  with _fresh_login(acct, acct.email, PASSWORD) as other:
    devices = acct.client.devices()
    assert acct.client.device.identifier in {d.identifier for d in devices}
    assert other.device.identifier in {d.identifier for d in devices}
    acct.client.deauthorize_sessions(PASSWORD)
    assert acct.client.get_cipher(acct.item.id).name == 'Keep me'  # this client logged in again
    other._expires_at = 0.0  # noqa: SLF001 - force the other session to refresh
    with pytest.raises(AuthenticationError):
      other.sync()


def test_profile_and_api_key_rotation(acct: Account) -> None:
  vw = acct.client
  vw.update_profile(name='After')
  assert vw.profile().name == 'After'
  client_id, secret = vw.get_api_key(PASSWORD)
  new_id, new_secret = vw.rotate_api_key(PASSWORD)
  assert (new_id, new_secret != secret) == (client_id, True)
  with acct.connect() as other, pytest.raises(AuthenticationError):
    other.login_api_key(client_id, secret, PASSWORD)
  with acct.connect() as other:
    other.login_api_key(new_id, new_secret, PASSWORD)
    assert other.is_unlocked


def test_password_hint(acct: Account) -> None:
  acct.client.set_password_hint(PASSWORD, 'think horses')
  with _fresh_login(acct, acct.email, PASSWORD) as vw:
    assert vw.is_unlocked


def test_delete_account(acct: Account) -> None:
  with pytest.raises(VaultwardenError, match='confirm'):
    acct.client.delete_account(PASSWORD, confirm='someone-else@example.org')
  acct.client.delete_account(PASSWORD, confirm=acct.email.upper())
  assert not acct.client.is_authenticated
  with acct.connect() as vw, pytest.raises(AuthenticationError):
    vw.login_password(acct.email, PASSWORD)
