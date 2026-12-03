# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Organizations, collections, members, groups and policies."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING, Any

from vaultwarden2 import _core, _encode, _merge, _offload, crypto
from vaultwarden2._json import JsonObject
from vaultwarden2.errors import ApiError, BulkOperationError, NotUnlockedError, UnsafeWriteError, VaultwardenError
from vaultwarden2.models import (
  Cipher,
  Collection,
  CollectionAccess,
  Group,
  Member,
  Organization,
  OrganizationExport,
  OrganizationUserType,
  Policy,
  PolicyType,
)

if TYPE_CHECKING:
  from collections.abc import Sequence

  from vaultwarden2.models import CollectionRef, GroupRef, ItemRef, MemberRef, OrganizationRef

from . import vault as _vault_mod
from .base import _collection_access, _collection_id, _item_id, _seg


class AsyncOrganizationsMixin(_vault_mod.AsyncVaultMixin):
  """Organizations and everything inside them.

  Organization items are encrypted with an item key wrapped with the organization key (older items directly with
  the organization key). Every confirmed member receives the organization key encrypted to their own public key. Admin rights in the organization are needed for most operations here.
  """

  async def create_organization(self, name: str, *, billing_email: str | None = None, collection_name: str = 'Default collection') -> Organization:
    """Create an organization owned by the logged-in user, with one initial collection.

    The organization key and the organization's RSA key pair are generated on this machine.

    Args:
      name: The organization name (plain text on the server).
      billing_email: The billing contact. Defaults to the account's email.
      collection_name: Name of the first collection (encrypted).

    Returns:
      The new organization, with the user as owner.

    Raises:
      NotUnlockedError: The account has no key pair.
      ApiError: The server refused (for example organization creation is restricted).
    """
    keys = self._require_keys()
    if keys.private_key is None:
      raise NotUnlockedError('account has no key pair')
    profile = self._profile or await self._load_profile()
    payload, org_key = await _offload.arun_cpu(
      _core.organization_payload, name, billing_email or profile.get_str('email') or '', collection_name, keys.private_key.public_key()
    )
    body = JsonObject(await self.request('POST', '/api/organizations', json=payload))
    org_id = body.get_str('id') or ''
    keys.org_keys[org_id] = org_key
    for org in await self.organizations():
      if org.id == org_id:
        return org
    raise ApiError(500, 'created organization not found in profile')

  async def rename_organization(self, organization: OrganizationRef, name: str, *, billing_email: str | None = None) -> None:
    """Rename an organization (owner only).

    Args:
      organization: The organization, as object, id or unique name.
      name: The new name.
      billing_email: A new billing email. Defaults to keeping the current one.

    Raises:
      UnsafeWriteError: The server did not return the current billing email and none was given; nothing was sent.
      VaultwardenError: The organization or a referenced member, group or collection was not found.
      ApiError: Not the owner.
    """
    org_id = await self._resolve_organization(organization)
    if billing_email is None:
      billing_email = JsonObject(await self.request('GET', f'/api/organizations/{_seg(org_id)}')).get_str('billingEmail')
      if not billing_email:
        raise UnsafeWriteError('the server did not return the billing email; pass billing_email= to avoid clearing it')
    await self.request('PUT', f'/api/organizations/{_seg(org_id)}', json={'name': name, 'billingEmail': billing_email})

  async def delete_organization(self, organization: OrganizationRef, password: str) -> None:
    """Delete an organization with all its items and collections. This cannot be undone.

    Args:
      organization: The organization, as object, id or unique name.
      password: The master password of the owner (the server re-checks it).

    Raises:
      VaultwardenError: The organization or a referenced member, group or collection was not found.
      ApiError: Wrong password or not the owner.
    """
    org_id = await self._resolve_organization(organization)
    await self.request('DELETE', f'/api/organizations/{_seg(org_id)}', json={'masterPasswordHash': await self._password_hash(password)})
    self._require_keys().org_keys.pop(org_id, None)

  async def leave_organization(self, organization: OrganizationRef) -> None:
    """Leave an organization. Its items are no longer accessible afterwards.

    Args:
      organization: The organization, as object, id or unique name.

    Raises:
      VaultwardenError: The organization or a referenced member, group or collection was not found.
      ApiError: The server refused (for example the last owner cannot leave).
    """
    org_id = await self._resolve_organization(organization)
    await self.request('POST', f'/api/organizations/{_seg(org_id)}/leave')
    self._require_keys().org_keys.pop(org_id, None)

  async def organization_collections(self, organization: OrganizationRef) -> list[Collection]:
    """All collections of an organization (admin view), decrypted.

    Args:
      organization: The organization, as object, id or unique name.

    Returns:
      The collections, including ones the user is not assigned to.

    Raises:
      VaultwardenError: The organization or a referenced member, group or collection was not found.
    """
    org_id = await self._resolve_organization(organization)
    body = JsonObject(await self.request('GET', f'/api/organizations/{_seg(org_id)}/collections'))
    keys = self._require_keys()
    return [_core.decrypt_collection({**c.raw, 'organizationId': c.get_str('organizationId') or org_id}, keys) for c in body.objs('data')]

  async def create_collection(
    self,
    organization: OrganizationRef,
    name: str,
    *,
    members: Sequence[tuple[MemberRef, CollectionAccess | None]] = (),
    external_id: str | None = None,
  ) -> Collection:
    """Create a collection.

    Collections are stored flat. The web vault and the apps nest them by name: `Ops/Servers` is shown inside `Ops`.

    Args:
      organization: The organization, as object, id or unique name.
      name: The collection name (encrypted with the organization key). Use `/` to nest it under another collection.
      members: Members to give access, as ``(member, access)`` pairs. ``access`` is a
        [CollectionAccess][vaultwarden2.models.CollectionAccess] for read-only / hide-passwords / manage rights,
        or None for normal access. ``member`` is an object, membership id or email.
      external_id: An identifier for directory synchronisation.

    Returns:
      The new collection.

    Raises:
      VaultwardenError: The organization or a referenced member, group or collection was not found.
    """
    org_id = await self._resolve_organization(organization)
    org_key = self._org_key(org_id)
    users = [await self._member_access(org_id, member, access) for member, access in members]
    payload = {'name': _merge.verified_encrypt(name, org_key), 'externalId': external_id, 'groups': [], 'users': users}
    body = await self.request('POST', f'/api/organizations/{_seg(org_id)}/collections', json=payload)
    return _core.decrypt_collection({**body, 'organizationId': org_id}, self._require_keys())

  async def rename_collection(self, collection: Collection, name: str) -> Collection:
    """Rename a collection; member and group access stay as they are.

    Args:
      collection: The collection (from ``organization_collections`` or ``collections``).
      name: The new name.

    Returns:
      The renamed collection.

    Raises:
      UnsafeWriteError: The server did not return the current access lists, so they could not be kept;
        nothing was sent.
    """
    org_id = collection.organization_id
    details = JsonObject(await self.request('GET', f'/api/organizations/{_seg(org_id)}/collections/{_seg(collection.id)}/details'))
    users = await self.request('GET', f'/api/organizations/{_seg(org_id)}/collections/{_seg(collection.id)}/users')
    payload = {
      'name': _merge.verified_encrypt(name, self._org_key(org_id)),
      'externalId': details.get_str('externalId'),
      'groups': _existing_list(details.get('groups'), "the collection's group access"),
      'users': _existing_list(users, "the collection's member access"),
    }
    body = await self.request('PUT', f'/api/organizations/{_seg(org_id)}/collections/{_seg(collection.id)}', json=payload)
    return _core.decrypt_collection({**body, 'organizationId': org_id}, self._require_keys())

  async def delete_collection(self, collection: Collection) -> None:
    """Delete a collection. Its items stay in the organization.

    Args:
      collection: The collection.
    """
    await self.request('DELETE', f'/api/organizations/{_seg(collection.organization_id)}/collections/{_seg(collection.id)}')

  async def organization_ciphers(self, organization: OrganizationRef) -> list[Cipher]:
    """All items of an organization (admin view), decrypted.

    Args:
      organization: The organization, as object, id or unique name.

    Returns:
      The organization's items, including ones in collections the user is not assigned to.

    Raises:
      CryptoError: An item cannot be decrypted.
    """
    org_id = await self._resolve_organization(organization)
    body = JsonObject(await self.request('GET', '/api/ciphers/organization-details', params={'organizationId': org_id}))
    return await _offload.arun_cpu(_core.decrypt_ciphers, [c.raw for c in body.objs('data')], self._require_keys())

  async def move_to_organization(self, item: ItemRef, organization: OrganizationRef, collections: Sequence[CollectionRef]) -> Cipher:
    """Move a personal item, with its attachments, into an organization.

    Everything is re-encrypted with the organization key: fields, attachment keys, and any other ciphertext in the
    item (such as passkeys). The payload is verified before it is sent.

    Args:
      item: The personal item, as object or id.
      organization: The organization, as object, id or unique name.
      collections: The collections to put the item in (objects or ids); at least one.

    Returns:
      The item, now owned by the organization.

    Raises:
      VaultwardenError: No collections given, or the item already belongs to an organization.
      UnsafeWriteError: The item holds data that cannot be re-encrypted (unknown key or format), an old-style
        attachment without its own key, or verification failed. Nothing was sent.
    """
    if not collections:
      raise VaultwardenError('organization items need at least one collection')
    org_id = await self._resolve_organization(organization)
    keys = self._require_keys()
    cipher = await self._resolve_cipher(item)
    if cipher.organization_id:
      raise VaultwardenError('item already belongs to an organization')
    body = await _offload.arun_cpu(_encode.encode_share, cipher, keys, self._user_id(), org_id)
    await _offload.arun_cpu(_merge.verify_new, body, keys, replace(cipher, organization_id=org_id))
    payload = {'cipher': body, 'collectionIds': [_collection_id(c) for c in collections]}
    return _core.decrypt_cipher(await self.request('PUT', f'/api/ciphers/{_seg(cipher.id)}/share', json=payload), keys)

  async def set_collections(self, item: ItemRef, collections: Sequence[CollectionRef]) -> Cipher:
    """Replace the collections an organization item belongs to.

    Args:
      item: The organization item, as object or id.
      collections: The new collections (objects or ids); at least one, so the item stays reachable.

    Returns:
      The updated item.

    Raises:
      UnsafeWriteError: The list is empty; nothing was sent.
    """
    if not collections:
      raise UnsafeWriteError('an organization item needs at least one collection')
    item_id = _item_id(item)
    await self.request('PUT', f'/api/ciphers/{_seg(item_id)}/collections_v2', json={'collectionIds': [_collection_id(c) for c in collections]})
    return await self.get_cipher(item_id)

  async def members(self, organization: OrganizationRef) -> list[Member]:
    """The members of an organization, with role, status and collection access.

    Args:
      organization: The organization, as object, id or unique name.

    Returns:
      One entry per membership (including invited and revoked ones).
    """
    org_id = await self._resolve_organization(organization)
    body = JsonObject(await self.request('GET', f'/api/organizations/{_seg(org_id)}/users', params={'includeCollections': 'true'}))
    return [_core.parse_member(m.raw, org_id) for m in body.objs('data')]

  async def _resolve_member(self, org_id: str, member: MemberRef) -> Member:
    """Find a membership by object, id or email.

    Args:
      org_id: The organization id.
      member: The member reference.

    Returns:
      The membership.

    Raises:
      VaultwardenError: No such member.
    """
    for m in await self.members(org_id):
      if m.id == (member.id if isinstance(member, Member) else member) or (isinstance(member, str) and m.email and m.email.lower() == member.lower()):
        return m
    raise VaultwardenError(f'member {member if isinstance(member, str) else member.id!r} not found')

  async def _member_access(self, org_id: str, member: MemberRef, access: CollectionAccess | None) -> dict[str, Any]:
    """Collection access payload for one member.

    Args:
      org_id: The organization id.
      member: The member reference.
      access: The access rights, or None for normal access.

    Returns:
      The access entry as the server expects it.
    """
    resolved = await self._resolve_member(org_id, member)
    return _core.collection_access_payload(replace(access or CollectionAccess(id=''), id=resolved.id))

  async def invite(
    self,
    organization: OrganizationRef,
    emails: str | Sequence[str],
    *,
    role: OrganizationUserType = OrganizationUserType.USER,
    collections: Sequence[CollectionRef] = (),
    groups: Sequence[GroupRef] = (),
  ) -> None:
    """Invite users to an organization.

    On servers that send no emails (neither ``SMTP_HOST`` nor ``USE_SENDMAIL`` configured), existing accounts are accepted immediately and only need
    [confirm_member][vaultwarden2.AsyncVaultwardenClient.confirm_member]; otherwise the user accepts the mailed
    invitation first.

    Args:
      organization: The organization, as object, id or unique name.
      emails: One email address or several.
      role: The role of the new members.
      collections: Collections, as objects or ids, or [CollectionAccess][vaultwarden2.models.CollectionAccess] entries
        to set read-only, hide-passwords or manage rights.
      groups: Groups to add the new members to, as objects, ids or unique names.

    Raises:
      VaultwardenError: The organization or a referenced member, group or collection was not found.
      ApiError: The server refused (for example already a member, or invitations disabled).
    """
    org_id = await self._resolve_organization(organization)
    payload = {
      'emails': [emails] if isinstance(emails, str) else list(emails),
      'type': int(role),
      'groups': [await self._resolve_group(org_id, g) for g in groups],
      'collections': [_core.collection_access_payload(_collection_access(c)) for c in collections],
      'permissions': {},
    }
    await self.request('POST', f'/api/organizations/{_seg(org_id)}/users/invite', json=payload)

  async def confirm_member(self, organization: OrganizationRef, member: MemberRef, *, expected_public_key: str | None = None) -> Member:
    """Confirm an accepted member: share the organization key with them.

    The key is encrypted to the member's public key as provided by the server. A malicious server could substitute
    that key; compare it out of band and pass it as ``expected_public_key`` to rule that out.

    Args:
      organization: The organization, as object, id or unique name.
      member: The member, as [Member][vaultwarden2.models.Member], membership id or email address.
      expected_public_key: The member's public key (base64, as returned by
        [member_public_key][vaultwarden2.AsyncVaultwardenClient.member_public_key]) verified out of band.

    Returns:
      The confirmed membership.

    Raises:
      VaultwardenError: The member has no account yet, or the key does not match ``expected_public_key``
        (nothing was sent).
      CryptoError: The member's public key is invalid or shorter than 2048 bits (nothing was sent).
    """
    org_id = await self._resolve_organization(organization)
    resolved = await self._resolve_member(org_id, member)
    if not resolved.user_id:
      raise VaultwardenError('member has no account yet (invitation not accepted)')
    public_b64 = await self.member_public_key(resolved.user_id)
    if expected_public_key is not None and expected_public_key != public_b64:
      raise VaultwardenError('member public key does not match the expected key; not confirming')
    encrypted = crypto.rsa_encrypt(self._org_key(org_id).to_bytes(), crypto.load_public_key(public_b64))
    await self.request('POST', f'/api/organizations/{_seg(org_id)}/users/{_seg(resolved.id)}/confirm', json={'key': str(encrypted)})
    return await self._resolve_member(org_id, resolved.id)

  async def member_public_key(self, user_id: str) -> str:
    """The public key of a user, as stored on the server.

    Args:
      user_id: The user id (``Member.user_id``, not the membership id).

    Returns:
      The base64 public key.

    Raises:
      ApiError: No such user, or the server returned no key.
    """
    key = JsonObject(await self.request('GET', f'/api/users/{_seg(user_id)}/public-key')).get_str('publicKey')
    if not key:
      raise ApiError(500, 'server returned no public key')
    return key

  async def update_member(
    self,
    organization: OrganizationRef,
    member: MemberRef,
    *,
    role: OrganizationUserType | None = None,
    collections: Sequence[CollectionRef] | None = None,
    groups: Sequence[GroupRef] | None = None,
  ) -> Member:
    """Change a member's role, collection access and/or groups.

    Admins and owners always have access to all collections; the server drops per-collection assignments for them.

    Args:
      organization: The organization, as object, id or unique name.
      member: The member, as [Member][vaultwarden2.models.Member], membership id or email address.
      role: The new role. None keeps the current one.
      collections: Collections, as objects or ids, or [CollectionAccess][vaultwarden2.models.CollectionAccess] entries
        to set read-only, hide-passwords or manage rights. None keeps the current access; an empty list removes all.
        Keeping it reads the member's assignments collection by collection (one request per collection): the
        member list hides them for members with access to all collections, but the server replaces them on
        every member update.
      groups: The groups (objects, ids or unique names). None keeps the current groups.

    Returns:
      The updated membership.

    Raises:
      UnsafeWriteError: The server did not return data the update must send back (current access, groups or
        permissions); nothing was sent.
      VaultwardenError: The organization or a referenced member, group or collection was not found.
    """
    org_id = await self._resolve_organization(organization)
    current = await self._resolve_member(org_id, member)
    if collections is None:
      current_access = await self._member_direct_access(org_id, current.id)
    else:
      current_access = [_core.collection_access_payload(_collection_access(c)) for c in collections]
    # vaultwarden reports every manager as "custom" (type 4); `permissions` is null when the member has no extra
    # permissions (only "manage all collections" is supported, as access_all). Null is sent back as {}, which
    # the server reads the same way. A missing key means the answer is incomplete: refuse.
    if 'permissions' not in JsonObject(current.raw):
      raise UnsafeWriteError("the server did not return the member's permissions; not updating to avoid losing them")
    permissions = JsonObject(current.raw).get('permissions')
    payload = {
      'type': int(role if role is not None else (current.type if current.type is not None else OrganizationUserType.USER)),
      'collections': current_access,
      'groups': [await self._resolve_group(org_id, g) for g in groups] if groups is not None else await self._member_group_ids(org_id, current.id),
      'permissions': permissions if isinstance(permissions, dict) else {},
    }
    await self.request('PUT', f'/api/organizations/{_seg(org_id)}/users/{_seg(current.id)}', json=payload)
    return await self._resolve_member(org_id, current.id)

  async def _member_direct_access(self, org_id: str, member_id: str) -> list[dict[str, Any]]:
    """A member's direct collection assignments as stored on the server, in the shape a member update sends.

    The member list leaves them out for members with access to all collections (directly or through a group),
    while the server deletes and re-creates them on every member update; so they are read per collection.

    Args:
      org_id: The organization id.
      member_id: The membership id.

    Returns:
      The access entries.

    Raises:
      UnsafeWriteError: The server did not return a collection's member list.
    """
    body = JsonObject(await self.request('GET', f'/api/organizations/{_seg(org_id)}/collections'))
    if not isinstance(body.get('data'), list):
      raise UnsafeWriteError("the server did not return the organization's collections; not updating to avoid losing access")
    result = []
    for collection in body.objs('data'):
      collection_id = collection.get_str('id')
      if not collection_id:
        raise UnsafeWriteError('the server returned a collection without id; not updating to avoid losing access')
      users = _existing_list(
        await self.request('GET', f'/api/organizations/{_seg(org_id)}/collections/{_seg(collection_id)}/users'), "the collection's member access"
      )
      for entry in users:
        obj = JsonObject(entry)
        if obj.get_str('id') == member_id:
          result.append(_core.collection_access_payload(replace(_core.parse_collection_access(obj), id=collection_id)))
    return result

  async def revoke_member(self, organization: OrganizationRef, member: MemberRef) -> None:
    """Revoke a member's access. The membership is kept and can be restored.

    Args:
      organization: The organization, as object, id or unique name.
      member: The member, as [Member][vaultwarden2.models.Member], membership id or email address.
    """
    org_id = await self._resolve_organization(organization)
    await self.request('PUT', f'/api/organizations/{_seg(org_id)}/users/{_seg((await self._resolve_member(org_id, member)).id)}/revoke')

  async def restore_member(self, organization: OrganizationRef, member: MemberRef) -> None:
    """Restore a revoked member.

    Args:
      organization: The organization, as object, id or unique name.
      member: The member, as [Member][vaultwarden2.models.Member], membership id or email address.
    """
    org_id = await self._resolve_organization(organization)
    await self.request('PUT', f'/api/organizations/{_seg(org_id)}/users/{_seg((await self._resolve_member(org_id, member)).id)}/restore')

  async def remove_member(self, organization: OrganizationRef, member: MemberRef) -> None:
    """Remove a member from the organization.

    Args:
      organization: The organization, as object, id or unique name.
      member: The member, as [Member][vaultwarden2.models.Member], membership id or email address.
    """
    org_id = await self._resolve_organization(organization)
    await self.request('DELETE', f'/api/organizations/{_seg(org_id)}/users/{_seg((await self._resolve_member(org_id, member)).id)}')

  async def _member_ids(self, org_id: str, members: Sequence[MemberRef] | None, *, status: int | None = None) -> list[str]:
    """Membership ids for member references, or all members with a given status.

    Args:
      org_id: The organization id.
      members: The member references, or None for all members.
      status: With ``members`` None, only members in this status.

    Returns:
      The membership ids.

    Raises:
      VaultwardenError: A referenced member was not found.
    """
    all_members = await self.members(org_id)
    if members is None:
      return [m.id for m in all_members if status is None or m.status == status]
    ids = []
    for ref in members:
      key = ref.id if isinstance(ref, Member) else ref
      match = next((m for m in all_members if m.id == key or (m.email and m.email.lower() == key.lower())), None)
      if match is None:
        raise VaultwardenError(f'member {key!r} not found')
      ids.append(match.id)
    return ids

  @staticmethod
  def _bulk_result(body: Any) -> None:
    """Raise if a bulk member response reports failures.

    Args:
      body: The bulk response (``{data: [{id, error}]}``).

    Raises:
      BulkOperationError: At least one entry failed.
    """
    failures = {}
    for entry in JsonObject(body).objs('data'):
      error = entry.get_str('error')
      if error:
        failures[entry.get_str('id') or '?'] = error
    if failures:
      raise BulkOperationError(failures)

  async def confirm_members(self, organization: OrganizationRef, members: Sequence[MemberRef] | None = None) -> list[str]:
    """Confirm several accepted members at once.

    Public keys come from the server unverified; use ``confirm_member`` with ``expected_public_key`` where that
    matters.

    Args:
      organization: The organization, as object, id or unique name.
      members: The members, each as object, membership id or email address. None confirms every accepted member.

    Returns:
      The confirmed membership ids.

    Raises:
      UnsafeWriteError: The server returned no public key for a requested member; nothing was sent.
      CryptoError: A public key is invalid or too short; nothing was sent.
      BulkOperationError: Some confirmations failed; the others were applied.
    """
    org_id = await self._resolve_organization(organization)
    ids = await self._member_ids(org_id, members, status=1 if members is None else None)
    if not ids:
      return []
    org_key = self._org_key(org_id)
    body = JsonObject(await self.request('POST', f'/api/organizations/{_seg(org_id)}/users/public-keys', json={'ids': ids}))
    # Only the requested members, and each of them: the server silently leaves out unknown ids.
    public_keys = {entry.get_str('id'): entry.get_str('key') for entry in body.objs('data') if entry.get_str('id') in ids}
    missing = [i for i in ids if not public_keys.get(i)]
    if missing:
      raise UnsafeWriteError(f'the server returned no public key for {missing}; nothing was confirmed')
    keys = [{'id': i, 'key': str(crypto.rsa_encrypt(org_key.to_bytes(), crypto.load_public_key(public_keys[i] or '')))} for i in ids]
    self._bulk_result(await self.request('POST', f'/api/organizations/{_seg(org_id)}/users/confirm', json={'keys': keys}))
    return ids

  async def remove_members(self, organization: OrganizationRef, members: Sequence[MemberRef]) -> None:
    """Remove several members.

    Args:
      organization: The organization, as object, id or unique name.
      members: The members, each as object, membership id or email address.

    Raises:
      BulkOperationError: Some removals failed; the others were applied.
    """
    org_id = await self._resolve_organization(organization)
    ids = await self._member_ids(org_id, members)
    self._bulk_result(await self.request('DELETE', f'/api/organizations/{_seg(org_id)}/users', json={'ids': ids}))

  async def revoke_members(self, organization: OrganizationRef, members: Sequence[MemberRef]) -> None:
    """Revoke several members.

    Args:
      organization: The organization, as object, id or unique name.
      members: The members, each as object, membership id or email address.

    Raises:
      BulkOperationError: Some failed; the others were applied.
    """
    org_id = await self._resolve_organization(organization)
    ids = await self._member_ids(org_id, members)
    self._bulk_result(await self.request('PUT', f'/api/organizations/{_seg(org_id)}/users/revoke', json={'ids': ids}))

  async def restore_members(self, organization: OrganizationRef, members: Sequence[MemberRef]) -> None:
    """Restore several revoked members.

    Args:
      organization: The organization, as object, id or unique name.
      members: The members, each as object, membership id or email address.

    Raises:
      BulkOperationError: Some failed; the others were applied.
    """
    org_id = await self._resolve_organization(organization)
    ids = await self._member_ids(org_id, members)
    self._bulk_result(await self.request('PUT', f'/api/organizations/{_seg(org_id)}/users/restore', json={'ids': ids}))

  async def groups(self, organization: OrganizationRef) -> list[Group]:
    """The groups of an organization with their collection access.

    Needs ``ORG_GROUPS_ENABLED=true`` on the server.

    Args:
      organization: The organization, as object, id or unique name.

    Returns:
      The groups.
    """
    org_id = await self._resolve_organization(organization)
    body = JsonObject(await self.request('GET', f'/api/organizations/{_seg(org_id)}/groups/details'))
    return [_core.parse_group(g.raw, org_id) for g in body.objs('data')]

  async def _resolve_group(self, org_id: str, group: GroupRef) -> str:
    """Turn a group reference into an id.

    Args:
      org_id: The organization id.
      group: A group, its id or its unique name.

    Returns:
      The group id.

    Raises:
      VaultwardenError: Not found, or the name is ambiguous.
    """
    if isinstance(group, Group):
      return group.id
    groups = await self.groups(org_id)
    if any(g.id == group for g in groups):
      return group
    matches = [g.id for g in groups if g.name == group]
    if len(matches) != 1:
      raise VaultwardenError(f'group {group!r} not found' if not matches else f'group name {group!r} is ambiguous; pass the id')
    return matches[0]

  async def _member_group_ids(self, org_id: str, member_id: str) -> list[str]:
    """The groups a member belongs to.

    Args:
      org_id: The organization id.
      member_id: The membership id.

    Returns:
      The group ids.

    Raises:
      UnsafeWriteError: The server did not return the member's groups.
    """
    body = await self.request('GET', f'/api/organizations/{_seg(org_id)}/users/{_seg(member_id)}', params={'includeGroups': 'true'})
    return [g for g in _existing_list(JsonObject(body).get('groups'), "the member's groups") if isinstance(g, str)]

  async def group_members(self, organization: OrganizationRef, group: GroupRef) -> list[Member]:
    """The members of a group.

    Args:
      organization: The organization, as object, id or unique name.
      group: The group, as object, id or unique name.

    Returns:
      The members.
    """
    org_id = await self._resolve_organization(organization)
    group_id = await self._resolve_group(org_id, group)
    ids = set(await self._group_member_ids(org_id, group_id))
    return [m for m in await self.members(org_id) if m.id in ids]

  async def _group_member_ids(self, org_id: str, group_id: str) -> list[str]:
    """Membership ids of a group.

    Args:
      org_id: The organization id.
      group_id: The group id.

    Returns:
      The membership ids.

    Raises:
      UnsafeWriteError: The server did not return the group's members.
    """
    body = await self.request('GET', f'/api/organizations/{_seg(org_id)}/groups/{_seg(group_id)}/users')
    return [i for i in _existing_list(body, "the group's members") if isinstance(i, str)]

  async def _group_payload(
    self,
    org_id: str,
    name: str,
    collections: Sequence[CollectionRef],
    members: Sequence[MemberRef],
    external_id: str | None,
    *,
    access_all: bool,
  ) -> dict[str, Any]:
    """Request body for creating or updating a group.

    Args:
      org_id: The organization id.
      name: The group name.
      collections: Collection references with access rights.
      members: Member references.
      external_id: The directory-sync identifier.
      access_all: Give the group access to all collections.

    Returns:
      The request body.
    """
    return {
      'name': name,
      'accessAll': access_all,
      'externalId': external_id,
      'collections': [_core.collection_access_payload(_collection_access(c)) for c in collections],
      'users': await self._member_ids(org_id, members) if members else [],
    }

  async def create_group(
    self,
    organization: OrganizationRef,
    name: str,
    *,
    collections: Sequence[CollectionRef] = (),
    members: Sequence[MemberRef] = (),
    external_id: str | None = None,
  ) -> Group:
    """Create a group.

    Args:
      organization: The organization, as object, id or unique name.
      name: The group name (plain text on the server).
      collections: Collections, as objects or ids, or [CollectionAccess][vaultwarden2.models.CollectionAccess] entries
        to set read-only, hide-passwords or manage rights.
      members: The members, each as object, membership id or email address.
      external_id: An identifier for directory synchronisation.

    Returns:
      The new group.

    Raises:
      VaultwardenError: The organization or a referenced member, group or collection was not found.
    """
    org_id = await self._resolve_organization(organization)
    payload = await self._group_payload(org_id, name, collections, members, external_id, access_all=False)
    body = JsonObject(await self.request('POST', f'/api/organizations/{_seg(org_id)}/groups', json=payload))
    return await self._get_group(org_id, body.get_str('id') or '')

  async def _get_group(self, org_id: str, group_id: str) -> Group:
    """One group with its collection access.

    Args:
      org_id: The organization id.
      group_id: The group id.

    Returns:
      The group.
    """
    return _core.parse_group(await self.request('GET', f'/api/organizations/{_seg(org_id)}/groups/{_seg(group_id)}/details'), org_id)

  async def update_group(
    self,
    organization: OrganizationRef,
    group: GroupRef,
    *,
    name: str | None = None,
    collections: Sequence[CollectionRef] | None = None,
    members: Sequence[MemberRef] | None = None,
    access_all: bool = False,
  ) -> Group:
    """Change a group's name, collection access and/or members.

    The server does not report whether a group has access to all collections, but every update sets it: to
    ``access_all`` (False by default). The web vault does the same: its group requests carry no ``accessAll``,
    which the server reads as False. Pass ``access_all=True`` for a group that must keep access to all
    collections.

    Args:
      organization: The organization, as object, id or unique name.
      group: The group, as object, id or unique name.
      name: The new name. None keeps it.
      collections: Collections, as objects or ids, or [CollectionAccess][vaultwarden2.models.CollectionAccess] entries
        to set read-only, hide-passwords or manage rights. None keeps the current access.
      members: The members, each as object, membership id or email address. None keeps the current members.
      access_all: Give the group access to all collections. The current setting cannot be read from the server,
        so it is replaced by this value.

    Returns:
      The updated group.

    Raises:
      UnsafeWriteError: The server did not return the current access or members; nothing was sent.
      VaultwardenError: The organization or a referenced member, group or collection was not found.
    """
    org_id = await self._resolve_organization(organization)
    current = await self._get_group(org_id, await self._resolve_group(org_id, group))
    payload = await self._group_payload(
      org_id,
      name if name is not None else current.name,
      collections if collections is not None else _group_access(current),
      members if members is not None else await self._group_member_ids(org_id, current.id),
      current.external_id,
      access_all=access_all,
    )
    await self.request('PUT', f'/api/organizations/{_seg(org_id)}/groups/{_seg(current.id)}', json=payload)
    return await self._get_group(org_id, current.id)

  async def delete_group(self, organization: OrganizationRef, group: GroupRef) -> None:
    """Delete a group. Its members stay in the organization.

    Args:
      organization: The organization, as object, id or unique name.
      group: The group, as object, id or unique name.
    """
    org_id = await self._resolve_organization(organization)
    await self.request('DELETE', f'/api/organizations/{_seg(org_id)}/groups/{_seg(await self._resolve_group(org_id, group))}')

  async def policies(self, organization: OrganizationRef) -> list[Policy]:
    """The policies configured for an organization.

    Args:
      organization: The organization, as object, id or unique name.

    Returns:
      The configured policies; types that were never configured are not listed.
    """
    org_id = await self._resolve_organization(organization)
    body = JsonObject(await self.request('GET', f'/api/organizations/{_seg(org_id)}/policies'))
    return [_core.parse_policy(p.raw) for p in body.objs('data')]

  async def set_policy(
    self, organization: OrganizationRef, policy_type: PolicyType | int, *, enabled: bool = True, data: dict[str, Any] | None = None
  ) -> Policy:
    """Enable or disable a policy and set its options.

    Careful: policies take effect on existing members immediately. For example, enabling the two-step login policy
    revokes every member without two-step login. Check a policy's effect before enabling it on a live organization.

    Args:
      organization: The organization, as object, id or unique name.
      policy_type: The policy, see [PolicyType][vaultwarden2.models.PolicyType].
      enabled: Enable (True) or disable (False) the policy.
      data: Policy-specific options with camelCase keys as the server uses them, for example
        ``{'minLength': 20}`` for the password generator policy.

    Returns:
      The policy as stored.

    Raises:
      ApiError: The server refused (for example a policy that requires another one first).
    """
    org_id = await self._resolve_organization(organization)
    body = await self.request(
      'PUT', f'/api/organizations/{_seg(org_id)}/policies/{_seg(int(policy_type))}', json={'policy': {'enabled': enabled, 'data': data}}
    )
    return _core.parse_policy(body)

  async def organization_api_key(self, organization: OrganizationRef, password: str, *, rotate: bool = False) -> tuple[str, str]:
    """The organization API key (owner only).

    Args:
      organization: The organization, as object, id or unique name.
      password: The owner's master password (the server re-checks it).
      rotate: Issue a new secret and invalidate the old one.

    Returns:
      ``(client_id, client_secret)``; the client id is ``organization.<id>``.

    Raises:
      ApiError: Wrong password or not the owner.
    """
    org_id = await self._resolve_organization(organization)
    endpoint = 'rotate-api-key' if rotate else 'api-key'
    body = JsonObject(
      await self.request('POST', f'/api/organizations/{_seg(org_id)}/{endpoint}', json={'masterPasswordHash': await self._password_hash(password)})
    )
    secret = body.get_str('apiKey')
    if not secret:
      raise ApiError(500, 'server returned no apiKey')
    return f'organization.{org_id}', secret

  async def export_organization(self, organization: OrganizationRef) -> OrganizationExport:
    """All collections and items of an organization, decrypted.

    Write it out with [to_export_json][vaultwarden2.export.to_export_json] or
    [dump_organization][vaultwarden2.AsyncVaultwardenClient.dump_organization].

    Args:
      organization: The organization, as object, id or unique name.

    Returns:
      The collections and items.

    Raises:
      CryptoError: An item cannot be decrypted.
    """
    org_id = await self._resolve_organization(organization)
    body = JsonObject(await self.request('GET', f'/api/organizations/{_seg(org_id)}/export'))
    keys = self._require_keys()
    collections = tuple(_core.decrypt_collection({**c.raw, 'organizationId': c.get_str('organizationId') or org_id}, keys) for c in body.objs('collections'))
    ciphers = await _offload.arun_cpu(_core.decrypt_ciphers, [c.raw for c in body.objs('ciphers')], keys)
    return OrganizationExport(organization_id=org_id, collections=collections, ciphers=tuple(ciphers))


def _existing_list(value: Any, what: str) -> list[Any]:
  """A list returned by the server that an update will send back.

  Refuses instead of sending an empty list in its place, which would clear the data on the server.

  Args:
    value: The value from the server response.
    what: Description for the error message.

  Returns:
    The list.

  Raises:
    UnsafeWriteError: The server did not return a list.
  """
  if not isinstance(value, list):
    raise UnsafeWriteError(f'the server did not return {what}; not updating to avoid clearing it')
  return value


def _group_access(group: Group) -> list[CollectionAccess]:
  """The current collection access of a group, for sending it back unchanged.

  Args:
    group: The group.

  Returns:
    The access entries.

  Raises:
    UnsafeWriteError: The server did not return the group's collection access.
  """
  _existing_list(JsonObject(group.raw).get('collections'), "the group's collection access")
  return list(group.collections)
