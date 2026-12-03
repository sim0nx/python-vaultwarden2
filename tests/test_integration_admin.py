# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Admin panel against a real vaultwarden, for both clients. Needs VW_ADMIN_TOKEN; skipped otherwise."""

from __future__ import annotations

import time
import uuid
from typing import TYPE_CHECKING

import pytest

from vaultwarden2 import ApiError, AuthenticationError, TwoFactorRequiredError, UnsafeWriteError
from vaultwarden2.crypto import KdfParams
from vaultwarden2.models import OrganizationUserType
from vaultwarden2.totp import totp_code

if TYPE_CHECKING:
  from collections.abc import Callable

  from conftest import Connect

  from vaultwarden2 import VaultwardenAdmin, VaultwardenClient

  AdminConnect = Callable[..., VaultwardenAdmin]

pytestmark = pytest.mark.integration

PASSWORD = 'correct horse battery staple'


def _user(connect: Connect) -> tuple[VaultwardenClient, str]:
  email = f'it-{uuid.uuid4().hex[:12]}@example.org'
  vw = connect()
  vw.register(email, PASSWORD, name='Admin test', kdf=KdfParams.pbkdf2(100_000))
  vw.login_password(email, PASSWORD)
  return vw, email


def _can_login(connect: Connect, email: str) -> bool:
  with connect() as vw:
    try:
      vw.login_password(email, PASSWORD)
    except AuthenticationError:
      return False
    return True


def test_wrong_token_is_rejected(admin_connect: AdminConnect) -> None:
  with admin_connect('definitely-wrong') as admin, pytest.raises(AuthenticationError):
    admin.users()


def test_token_hidden_from_repr(admin_connect: AdminConnect) -> None:
  with admin_connect('secret-token-value') as admin:
    assert 'secret-token-value' not in repr(admin)


def test_users_lookup_and_session_renewal(admin_connect: AdminConnect, connect: Connect) -> None:
  vw, email = _user(connect)
  with vw, admin_connect() as admin:
    user = next(u for u in admin.users() if u.email == email)
    assert (user.name, user.enabled, user.created_at is not None) == ('Admin test', True, True)
    assert admin.get_user(user.id).email == email
    assert admin.get_user(email).id == user.id
    admin._http.cookies.clear()  # noqa: SLF001 - simulate an expired admin session
    assert admin.get_user(email).id == user.id


def test_disable_enable_deauthorize(admin_connect: AdminConnect, connect: Connect) -> None:
  vw, email = _user(connect)
  with vw, admin_connect() as admin:
    admin.disable_user(email)
    assert not admin.get_user(email).enabled
    assert not _can_login(connect, email)
    admin.enable_user(email)
    assert _can_login(connect, email)

    admin.deauthorize_user(email)
    vw._expires_at = 0.0  # noqa: SLF001 - force the session to refresh
    with pytest.raises(AuthenticationError):
      vw.sync()


def test_remove_two_factor(admin_connect: AdminConnect, connect: Connect) -> None:
  vw, email = _user(connect)
  with vw, admin_connect() as admin:
    setup = vw.begin_totp_setup(PASSWORD)
    vw.finish_totp_setup(setup, PASSWORD, totp_code(setup.secret).code)
    assert admin.get_user(email).two_factor_enabled
    with connect() as other, pytest.raises(TwoFactorRequiredError):
      other.login_password(email, PASSWORD)
    admin.remove_two_factor(email)
    assert not admin.get_user(email).two_factor_enabled
    assert _can_login(connect, email)


def test_organizations_roles_and_deletion(admin_connect: AdminConnect, connect: Connect) -> None:
  owner, owner_email = _user(connect)
  member, member_email = _user(connect)
  with owner, member, admin_connect() as admin:
    org = owner.create_organization(f'Acme {uuid.uuid4().hex[:6]}')
    owner.invite(org, member_email)
    owner.confirm_members(org)

    admin_org = next(o for o in admin.organizations() if o.id == org.id)
    assert admin_org.name == org.name
    assert [u.email for u in admin_org.owners] == [owner_email]
    assert {u.email for u, _ in admin_org.members} == {owner_email, member_email}

    admin.set_organization_role(member_email, org.name or '', OrganizationUserType.ADMIN)
    assert next(m for m in owner.members(org) if m.email == member_email).type == OrganizationUserType.ADMIN
    with pytest.raises(ApiError, match='last owner'):
      admin.set_organization_role(owner_email, org.id, OrganizationUserType.USER)

    admin.delete_organization(org.id)
    assert owner.organizations() == []
    assert org.id not in {o.id for o in admin.organizations()}


def test_invite_and_delete_user(admin_connect: AdminConnect, connect: Connect) -> None:
  email = f'it-{uuid.uuid4().hex[:12]}@example.org'
  with admin_connect() as admin:
    invited = admin.invite_user(email)
    assert invited.email == email
    with connect() as vw:  # the invited person registers
      vw.register(email, PASSWORD, kdf=KdfParams.pbkdf2(100_000))
    assert _can_login(connect, email)
    admin.delete_user(email)
    assert email not in {u.email for u in admin.users()}
    assert not _can_login(connect, email)


def test_diagnostics_and_config_guards(admin_connect: AdminConnect) -> None:
  with admin_connect() as admin:
    config = admin.diagnostics_config()
    assert 'signups_allowed' in config or any(k.startswith('_') for k in config)
    with pytest.raises(UnsafeWriteError, match='replace-all-settings'):
      admin.set_config({'signups_allowed': True}, confirm='yes')
    with pytest.raises(UnsafeWriteError, match='snake_case'):
      admin.set_config({'SignupsAllowed': True}, confirm='replace-all-settings')


def test_set_config_replaces_saved_settings(admin_connect: AdminConnect) -> None:
  # The test server keeps its settings in the environment; panel settings saved here must not change behaviour.
  with admin_connect() as admin:
    admin.set_config({'signups_allowed': True, 'invitations_allowed': True}, confirm='replace-all-settings')
    admin.set_config({}, confirm='replace-all-settings')  # remove all panel settings again


def test_backup_database(admin_connect: AdminConnect) -> None:
  time.sleep(1.1)  # the server names backups by the second; the other client variant may have just made one
  with admin_connect() as admin:
    assert 'successful' in admin.backup_database()
