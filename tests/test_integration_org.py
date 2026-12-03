# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Organizations against a real vaultwarden: two accounts (owner + member). Skipped when no server is reachable."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING

import pytest

from vaultwarden2 import ApiError, VaultwardenClient, VaultwardenError
from vaultwarden2.crypto import KdfParams
from vaultwarden2.models import CollectionAccess, MemberStatus, OrganizationUserType

if TYPE_CHECKING:
  from collections.abc import Iterator

  from conftest import Connect

pytestmark = pytest.mark.integration

PASSWORD = 'correct horse battery staple'


@dataclass
class People:
  owner: VaultwardenClient
  member: VaultwardenClient
  member_email: str


def _account(connect: Connect) -> tuple[VaultwardenClient, str]:
  email = f'it-{uuid.uuid4().hex[:12]}@example.org'
  vw = connect()
  vw.register(email, PASSWORD, kdf=KdfParams.pbkdf2(100_000))
  vw.login_password(email, PASSWORD)
  return vw, email


@pytest.fixture
def people(connect: Connect) -> Iterator[People]:
  owner, _ = _account(connect)
  member, member_email = _account(connect)
  with owner, member:
    yield People(owner, member, member_email)


def test_organization_lifecycle(people: People) -> None:
  vw = people.owner
  org = vw.create_organization('Acme', collection_name='General')
  assert org.name == 'Acme'
  assert org.type == OrganizationUserType.OWNER
  assert [c.name for c in vw.organization_collections(org)] == ['General']
  vw.rename_organization('Acme', 'Acme Inc')
  assert [o.name for o in vw.organizations()] == ['Acme Inc']
  with pytest.raises(ApiError):
    vw.delete_organization(org, 'wrong password')
  vw.delete_organization(org, PASSWORD)
  assert vw.organizations() == []


def test_collections_and_org_items(people: People) -> None:
  vw = people.owner
  org = vw.create_organization('Acme')
  ops = vw.create_collection(org, 'Ops')
  item = vw.create_login('DB', username='root', password='pw', organization='Acme', collections=[ops])
  assert item.organization_id == org.id
  assert item.collection_ids == (ops.id,)
  assert [c.name for c in vw.organization_ciphers(org)] == ['DB']
  assert {c.name for c in vw.sync().ciphers} == {'DB'}

  renamed = vw.rename_collection(ops, 'Operations')
  assert renamed.name == 'Operations'
  default = next(c for c in vw.organization_collections(org) if c.name == 'Default collection')
  assert set(vw.set_collections(item, [ops, default]).collection_ids) == {ops.id, default.id}
  vw.delete_collection(renamed)
  assert [c.name for c in vw.organization_collections(org)] == ['Default collection']
  with pytest.raises(VaultwardenError, match='collection'):
    vw.create_note('x', 'y', organization=org)


def test_move_personal_item_with_attachment_to_org(people: People) -> None:
  vw = people.owner
  org = vw.create_organization('Acme')
  collection = vw.organization_collections(org)[0]
  item = vw.create_login('Mine', password='pw', uris=['https://example.org'])
  item = vw.add_attachment(item, 'secret.txt', b'top secret')
  vw.set_password(item, 'pw2')  # creates password history encrypted with the user key

  moved = vw.move_to_organization(item, org, [collection])
  assert moved.organization_id == org.id
  fresh = vw.get_cipher(moved.id)
  assert fresh.login is not None
  assert fresh.login.password == 'pw2'
  assert [p.password for p in fresh.password_history] == ['pw']
  assert vw.download_attachment(fresh, fresh.attachments[0]) == b'top secret'


def test_members(people: People) -> None:
  owner, member = people.owner, people.member
  org = owner.create_organization('Acme')
  shared = owner.create_collection(org, 'Shared')
  secret = owner.create_collection(org, 'Secret')
  owner.create_note('Shared note', 'hello', organization=org, collections=[shared])
  owner.create_note('Secret note', 'nope', organization=org, collections=[secret])

  owner.invite(org, people.member_email, collections=[CollectionAccess(id=shared.id, read_only=True)])
  invited = next(m for m in owner.members(org) if m.email == people.member_email)
  assert invited.status == MemberStatus.ACCEPTED  # server without mail: existing accounts are accepted directly
  assert [(c.id, c.read_only) for c in invited.collections] == [(shared.id, True)]

  with pytest.raises(VaultwardenError, match='does not match'):
    owner.confirm_member(org, people.member_email, expected_public_key='bogus')
  member_key = owner.member_public_key(invited.user_id or '')
  confirmed = owner.confirm_member(org, people.member_email, expected_public_key=member_key)
  assert confirmed.status == MemberStatus.CONFIRMED

  vault = member.sync()
  assert [c.name for c in vault.ciphers] == ['Shared note']
  assert vault.ciphers[0].notes == 'hello'
  assert not vault.ciphers[0].edit
  assert [o.name for o in vault.organizations] == ['Acme']

  updated = owner.update_member(org, people.member_email, collections=[shared, secret])
  assert updated.type == OrganizationUserType.USER
  assert {(c.id, c.read_only) for c in updated.collections} == {(shared.id, False), (secret.id, False)}
  assert {c.name for c in member.sync().ciphers} == {'Shared note', 'Secret note'}

  # Admins see every collection; the server drops per-collection assignments for them.
  admin = owner.update_member(org, people.member_email, role=OrganizationUserType.ADMIN)
  assert (admin.type, admin.collections) == (OrganizationUserType.ADMIN, ())
  assert {c.name for c in member.sync().ciphers} == {'Shared note', 'Secret note'}
  owner.update_member(org, people.member_email, role=OrganizationUserType.USER, collections=[shared])
  assert {c.name for c in member.sync().ciphers} == {'Shared note'}

  owner.revoke_member(org, people.member_email)
  assert next(m for m in owner.members(org) if m.email == people.member_email).status == MemberStatus.REVOKED
  owner.restore_member(org, people.member_email)
  assert next(m for m in owner.members(org) if m.email == people.member_email).status == MemberStatus.CONFIRMED

  member.leave_organization(org.id)
  assert member.organizations() == []
  assert people.member_email not in [m.email for m in owner.members(org)]


def test_remove_member(people: People) -> None:
  owner = people.owner
  org = owner.create_organization('Acme')
  owner.invite(org, people.member_email)
  assert people.member_email in [m.email for m in owner.members(org)]
  owner.remove_member(org, people.member_email)
  assert people.member_email not in [m.email for m in owner.members(org)]
  assert people.member.organizations() == []


def test_manager_member_can_be_updated(people: People) -> None:
  # vaultwarden reports managers as CUSTOM with permissions null; updates must still work.
  owner = people.owner
  org = owner.create_organization('Acme')
  ops, dev = owner.create_collection(org, 'Ops'), owner.create_collection(org, 'Dev')
  owner.invite(org, people.member_email, role=OrganizationUserType.MANAGER, collections=[ops])
  owner.confirm_members(org)
  manager = next(m for m in owner.members(org) if m.email == people.member_email)
  assert manager.type == OrganizationUserType.CUSTOM
  assert manager.raw.get('permissions') is None
  updated = owner.update_member(org, people.member_email, collections=[ops, dev])
  assert {c.id for c in updated.collections} == {ops.id, dev.id}
  assert updated.type == OrganizationUserType.CUSTOM
