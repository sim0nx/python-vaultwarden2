# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Groups, policies, bulk members, org API key and export against a real vaultwarden."""

from __future__ import annotations

import gzip
import json
import uuid
from typing import TYPE_CHECKING

import pytest

from vaultwarden2 import ApiError, VaultwardenClient
from vaultwarden2.crypto import KdfParams
from vaultwarden2.dump import load_dump
from vaultwarden2.export import to_export_dict, to_export_json
from vaultwarden2.models import CollectionAccess, MemberStatus, PolicyType

if TYPE_CHECKING:
  from collections.abc import Iterator
  from pathlib import Path

  from conftest import Connect

pytestmark = pytest.mark.integration

PASSWORD = 'correct horse battery staple'


def _account(connect: Connect) -> tuple[VaultwardenClient, str]:
  email = f'it-{uuid.uuid4().hex[:12]}@example.org'
  vw = connect()
  vw.register(email, PASSWORD, kdf=KdfParams.pbkdf2(100_000))
  vw.login_password(email, PASSWORD)
  return vw, email


@pytest.fixture
def team(connect: Connect) -> Iterator[tuple[VaultwardenClient, list[tuple[VaultwardenClient, str]]]]:
  owner, _ = _account(connect)
  others = [_account(connect) for _ in range(3)]
  try:
    yield owner, others
  finally:
    owner.close()
    for client, _ in others:
      client.close()


def test_bulk_members(team: tuple[VaultwardenClient, list[tuple[VaultwardenClient, str]]]) -> None:
  owner, others = team
  emails = [e for _, e in others]
  org = owner.create_organization('Acme')
  owner.invite(org, emails)
  confirmed = owner.confirm_members(org)
  assert len(confirmed) == 3
  assert {m.status for m in owner.members(org) if m.email in emails} == {MemberStatus.CONFIRMED}
  assert all(client.organizations() for client, _ in others)

  owner.revoke_members(org, emails[:2])
  status = {m.email: m.status for m in owner.members(org)}
  assert [status[e] for e in emails] == [MemberStatus.REVOKED, MemberStatus.REVOKED, MemberStatus.CONFIRMED]
  owner.restore_members(org, emails[:2])
  owner.remove_members(org, emails)
  assert not {m.email for m in owner.members(org)} & set(emails)


def test_groups(team: tuple[VaultwardenClient, list[tuple[VaultwardenClient, str]]]) -> None:
  owner, others = team
  (alice, alice_email), (bob, bob_email) = others[0], others[1]
  org = owner.create_organization('Acme')
  ops, dev = owner.create_collection(org, 'Ops'), owner.create_collection(org, 'Dev')
  owner.create_note('Ops note', 'o', organization=org, collections=[ops])
  owner.create_note('Dev note', 'd', organization=org, collections=[dev])
  owner.invite(org, [alice_email, bob_email])
  owner.confirm_members(org)

  group = owner.create_group(org, 'Operators', collections=[CollectionAccess(id=ops.id, read_only=True)], members=[alice_email])
  assert group.name == 'Operators'
  assert [(c.id, c.read_only) for c in group.collections] == [(ops.id, True)]
  assert [m.email for m in owner.group_members(org, group)] == [alice_email]
  assert [c.name for c in alice.sync().ciphers] == ['Ops note']
  assert bob.sync().ciphers == ()

  group = owner.update_group(org, 'Operators', name='Ops team', collections=[ops, dev], members=[alice_email, bob_email])
  assert group.name == 'Ops team'
  assert {m.email for m in owner.group_members(org, group)} == {alice_email, bob_email}
  assert {c.name for c in bob.sync().ciphers} == {'Ops note', 'Dev note'}

  # updating a member keeps their group memberships
  owner.update_member(org, bob_email, collections=[])
  assert {m.email for m in owner.group_members(org, group)} == {alice_email, bob_email}

  owner.delete_group(org, group)
  assert owner.groups(org) == []
  assert bob.sync().ciphers == ()


def test_policies(team: tuple[VaultwardenClient, list[tuple[VaultwardenClient, str]]]) -> None:
  owner, _ = team
  org = owner.create_organization('Acme')
  policy = owner.set_policy(org, PolicyType.PASSWORD_GENERATOR, data={'minLength': 20, 'useUpper': True})
  assert (policy.type, policy.enabled, policy.data) == (PolicyType.PASSWORD_GENERATOR, True, {'minLength': 20, 'useUpper': True})
  owner.set_policy(org, PolicyType.PASSWORD_GENERATOR, enabled=False, data=policy.data)
  by_type = {p.type: p for p in owner.policies(org)}
  assert not by_type[PolicyType.PASSWORD_GENERATOR].enabled


def test_organization_api_key(team: tuple[VaultwardenClient, list[tuple[VaultwardenClient, str]]]) -> None:
  owner, _ = team
  org = owner.create_organization('Acme')
  client_id, secret = owner.organization_api_key(org, PASSWORD)
  assert client_id == f'organization.{org.id}'
  assert owner.organization_api_key(org, PASSWORD) == (client_id, secret)
  _, rotated = owner.organization_api_key(org, PASSWORD, rotate=True)
  assert rotated != secret
  with pytest.raises(ApiError):
    owner.organization_api_key(org, 'wrong password')


def test_exports(team: tuple[VaultwardenClient, list[tuple[VaultwardenClient, str]]]) -> None:
  owner, _ = team
  org = owner.create_organization('Acme')
  collection = owner.organization_collections(org)[0]
  owner.create_login('Org login', username='u', password='p', uris=['https://x'], organization=org, collections=[collection])
  owner.create_card('Org card', number='4111', organization=org, collections=[collection])
  folder = owner.create_folder('Personal')
  owner.create_note('My note', 'private', folder=folder)

  org_json = json.loads(to_export_json(owner.export_organization(org)))
  assert org_json['encrypted'] is False
  assert [c['name'] for c in org_json['collections']] == ['Default collection']
  items = {i['name']: i for i in org_json['items']}
  assert set(items) == {'Org login', 'Org card'}
  assert items['Org login']['login']['password'] == 'p'
  assert items['Org login']['collectionIds'] == [collection.id]
  assert items['Org card']['card']['number'] == '4111'

  personal = to_export_dict(owner.sync())
  assert [f['name'] for f in personal['folders']] == ['Personal']
  assert [(i['name'], i['notes'], i['folderId']) for i in personal['items']] == [('My note', 'private', folder.id)]


def test_encrypted_dumps(team: tuple[VaultwardenClient, list[tuple[VaultwardenClient, str]]], tmp_path: Path) -> None:
  owner, _ = team
  org = owner.create_organization('Acme')
  owner.create_login('Org login', password='p', organization=org, collections=[owner.organization_collections(org)[0]])
  owner.create_note('My note', 'private')

  owner.dump_vault(tmp_path / 'personal.vwdump', 'backup passphrase')
  owner.dump_organization(org, tmp_path / 'org.vwdump', 'backup passphrase', compressor=gzip)

  personal = load_dump(tmp_path / 'personal.vwdump', 'backup passphrase')
  assert [(i['name'], i['notes']) for i in personal['items']] == [('My note', 'private')]
  org_dump = load_dump(tmp_path / 'org.vwdump', 'backup passphrase')
  assert [i['login']['password'] for i in org_dump['items']] == ['p']


def test_member_update_keeps_direct_access_hidden_by_an_access_all_group(
  team: tuple[VaultwardenClient, list[tuple[VaultwardenClient, str]]],
) -> None:
  owner, others = team
  alice, alice_email = others[0]
  org = owner.create_organization('Acme')
  ops, dev = owner.create_collection(org, 'Ops'), owner.create_collection(org, 'Dev')
  owner.create_note('Ops note', 'o', organization=org, collections=[ops])
  owner.create_note('Dev note', 'd', organization=org, collections=[dev])
  owner.invite(org, alice_email, collections=[CollectionAccess(id=ops.id, read_only=True)])
  owner.confirm_members(org)

  group = owner.create_group(org, 'Everyone', members=[alice_email])
  owner.update_group(org, group, members=[alice_email], access_all=True)
  assert {c.name for c in alice.sync().ciphers} == {'Ops note', 'Dev note'}
  # The member list now hides Alice's direct assignment, but the server would delete it on the next update.
  assert next(m for m in owner.members(org) if m.email == alice_email).collections == ()

  owner.update_member(org, alice_email, groups=[])  # leaves the group; collections=None keeps direct access
  member = next(m for m in owner.members(org) if m.email == alice_email)
  assert [(c.id, c.read_only) for c in member.collections] == [(ops.id, True)]
  assert [c.name for c in alice.sync().ciphers] == ['Ops note']
