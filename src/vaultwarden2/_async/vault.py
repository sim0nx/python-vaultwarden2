# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Personal vault: items, folders, attachments."""

from __future__ import annotations

import functools
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from vaultwarden2 import _core, _encode, _merge, _offload, crypto
from vaultwarden2 import search as _search
from vaultwarden2._json import JsonObject
from vaultwarden2.crypto import SymmetricKey
from vaultwarden2.errors import ApiError, UnsafeWriteError, VaultwardenError
from vaultwarden2.models import (
  Attachment,
  Card,
  Cipher,
  CipherType,
  Collection,
  CustomField,
  FieldType,
  Folder,
  Identity,
  Login,
  LoginUri,
  Organization,
  RepromptType,
  SshKey,
)

if TYPE_CHECKING:
  from collections.abc import Callable, Mapping, Sequence

  from vaultwarden2.models import CollectionRef, FolderRef, ItemRef, OrganizationRef, Profile, Vault

from . import account as _account_mod
from .base import _collection_id, _item_id, _seg


class AsyncVaultMixin(_account_mod.AsyncAccountMixin):
  """Reading, searching and changing vault items, folders and attachments."""

  async def profile(self) -> Profile:
    """The logged-in account.

    Returns:
      The account profile (id, email, name, verification and premium state).
    """
    return _core.parse_profile(await self._load_profile())

  async def sync(self, *, include_archived: bool = False) -> Vault:
    """Fetch and decrypt the whole vault in one request.

    Items that cannot be decrypted are skipped and listed in ``vault.undecryptable``; parts of items that cannot
    be interpreted are listed in ``item.issues``. Both are reported on the ``vaultwarden2`` logger and as one
    [VaultwardenDataWarning][vaultwarden2.VaultwardenDataWarning].

    Args:
      include_archived: Also return archived items. Items in the trash are always included
        (see ``Cipher.is_deleted``).

    Returns:
      Profile, folders, items (personal and organization), collections and organizations.

    Raises:
      ApiError: The server's answer is not a vault (for example a proxy page), so it is not reported as empty.

    Example:
      ```python
      vault = await vw.sync()
      for item in vault.ciphers:
        if item.login and not item.is_deleted:
          print(item.name, item.login.username)
      ```
    """
    keys = self._require_keys()
    body = await self.request('GET', '/api/sync', params={'excludeDomains': 'true'})
    if not isinstance(body, dict) or not isinstance(JsonObject(body).get('ciphers'), list):
      raise ApiError(200, 'the sync response has no item list; refusing to report an empty vault')
    vault = await _offload.arun_cpu(_core.decrypt_vault, body, keys)
    self._profile = JsonObject(vault.profile.raw)
    if include_archived:
      return vault
    return replace(vault, ciphers=tuple(c for c in vault.ciphers if not c.is_archived))

  async def folders(self) -> list[Folder]:
    """All folders, decrypted.

    Returns:
      The folders of the logged-in account.
    """
    keys = self._require_keys()
    body = JsonObject(await self.request('GET', '/api/folders'))
    return [_core.decrypt_folder(f.raw, keys) for f in body.objs('data')]

  async def get_folder(self, folder_id: str) -> Folder:
    """One folder, decrypted.

    Args:
      folder_id: The folder id.

    Returns:
      The folder.

    Raises:
      ApiError: No such folder.
    """
    return _core.decrypt_folder(await self.request('GET', f'/api/folders/{_seg(folder_id)}'), self._require_keys())

  async def ciphers(self, *, include_archived: bool = False) -> list[Cipher]:
    """All items (personal and organization), decrypted.

    Unlike [sync][vaultwarden2.AsyncVaultwardenClient.sync], an item that cannot be decrypted is an error here.

    Args:
      include_archived: Also return archived items.

    Returns:
      The items.

    Raises:
      CryptoError: An item cannot be decrypted.
    """
    keys = self._require_keys()
    body = JsonObject(await self.request('GET', '/api/ciphers'))
    items = await _offload.arun_cpu(_core.decrypt_ciphers, [c.raw for c in body.objs('data')], keys)
    return items if include_archived else [c for c in items if not c.is_archived]

  async def search(self, query: str, *, include_archived: bool = False, include_deleted: bool = False) -> list[Cipher]:
    """Find items by text, locally (the server cannot search encrypted data).

    Searches names, usernames, URIs, notes and custom field names, case-insensitively. Passwords and hidden
    values are never searched. See [vaultwarden2.search.search][].

    Args:
      query: The text to look for.
      include_archived: Also search archived items.
      include_deleted: Also search items in the trash.

    Returns:
      The matching items, in vault order.
    """
    vault = await self.sync(include_archived=True)
    return _search.search(vault.ciphers, query, include_archived=include_archived, include_deleted=include_deleted)

  async def find_by_uri(self, url: str, *, mode: _search.SearchMode = 'host', include_archived: bool = False, include_deleted: bool = False) -> list[Cipher]:
    """Find login items for a URL, locally. See [vaultwarden2.search.find_by_uri][].

    Args:
      url: The address to look up; the scheme is optional (``github.com`` works).
      mode: ``'host'`` finds items with a URI on exactly the same host (and port). ``'autofill'`` applies each
        stored URI's own match rule like browser autofill (base domain by default; needs the ``psl`` extra for
        exact base-domain matching).
      include_archived: Also return archived items.
      include_deleted: Also return items in the trash.

    Returns:
      The matching login items.
    """
    vault = await self.sync(include_archived=True)
    return _search.find_by_uri(vault.ciphers, url, mode=mode, include_archived=include_archived, include_deleted=include_deleted)

  async def get_cipher(self, cipher_id: str) -> Cipher:
    """One item, fresh from the server and decrypted.

    Args:
      cipher_id: The item id.

    Returns:
      The item.

    Raises:
      ApiError: No such item, or no access to it.
      CryptoError: The item cannot be decrypted.
    """
    return _core.decrypt_cipher(await self.request('GET', f'/api/ciphers/{_seg(cipher_id)}'), self._require_keys())

  async def organizations(self) -> list[Organization]:
    """The organizations the user is a member of.

    Also refreshes the organization keys, so items of newly confirmed memberships can be decrypted.

    Returns:
      The memberships, with role and status.
    """
    profile = await self._load_profile()
    _core.load_org_keys(profile, self._require_keys())
    return [_core.parse_organization(o) for o in profile.objs('organizations')]

  async def collections(self) -> list[Collection]:
    """The collections the user can access, decrypted.

    Returns:
      The collections, across all organizations.
    """
    keys = self._require_keys()
    body = JsonObject(await self.request('GET', '/api/collections'))
    return [_core.decrypt_collection(c.raw, keys) for c in body.objs('data')]

  async def _resolve_cipher(self, item: ItemRef) -> Cipher:
    """The current server version of an item.

    Args:
      item: An item or its id.

    Returns:
      The item, fetched again from the server.
    """
    return await self.get_cipher(item.id if isinstance(item, Cipher) else item)

  async def _resolve_folder(self, folder: FolderRef | None) -> str | None:
    """Turn a folder reference into an id.

    Args:
      folder: A folder, its id, its unique name, or None.

    Returns:
      The folder id, or None for "no folder".

    Raises:
      VaultwardenError: No folder with that id or name, or the name is used by several folders.
    """
    if folder is None or isinstance(folder, Folder):
      return folder.id if folder else None
    folders = await self.folders()
    if any(f.id == folder for f in folders):
      return folder
    matches = [f.id for f in folders if f.name == folder]
    if len(matches) != 1:
      raise VaultwardenError(f'folder {folder!r} not found' if not matches else f'folder name {folder!r} is ambiguous; pass the id')
    return matches[0]

  async def _resolve_organization(self, organization: OrganizationRef) -> str:
    """Turn an organization reference into an id.

    Args:
      organization: An organization, its id or its unique name.

    Returns:
      The organization id.

    Raises:
      VaultwardenError: Not found, or the name is ambiguous.
    """
    if isinstance(organization, Organization):
      return organization.id
    orgs = await self.organizations()
    if any(o.id == organization for o in orgs):
      return organization
    matches = [o.id for o in orgs if o.name == organization]
    if len(matches) != 1:
      raise VaultwardenError(f'organization {organization!r} not found' if not matches else f'organization name {organization!r} is ambiguous; pass the id')
    return matches[0]

  async def create_cipher(self, cipher: Cipher) -> Cipher:
    """Create an item from a model.

    The item gets its own random item key (as in the official clients). The encrypted payload is decrypted again
    and checked before it is sent. For everyday cases the helpers such as
    [create_login][vaultwarden2.AsyncVaultwardenClient.create_login] are simpler.

    Args:
      cipher: The item to create. Its ``id`` is ignored. For an organization item set ``organization_id`` and
        ``collection_ids`` (at least one collection).

    Returns:
      The created item, decrypted, as stored on the server (with its id).

    Raises:
      UnsafeWriteError: The item carries data this library could not interpret (``cipher.issues``), or the
        payload failed verification; nothing was sent.
      ApiError: The server rejected the item.

    Example:
      ```python
      from vaultwarden2.models import Cipher, CipherType, Login
      item = await vw.create_cipher(Cipher(type=CipherType.LOGIN, name='GitHub', login=Login(username='alice')))
      ```
    """
    keys = self._require_keys()
    if cipher.issues:
      raise UnsafeWriteError('the item contains data this library cannot interpret; refusing to copy it')
    cipher = _merge.with_dated_history(cipher)
    if not JsonObject(cipher.raw).get_str('key'):  # own item key, like the official clients
      cipher = replace(cipher, raw={**cipher.raw, 'key': _encode.new_item_key(cipher, keys)})
    body = _encode.encode_cipher(cipher, keys, self._user_id())
    for server_owned in ('id', 'lastKnownRevisionDate', 'revisionDate', 'creationDate', 'deletedDate'):
      body.pop(server_owned, None)
    await _offload.arun_cpu(_merge.verify_new, body, keys, cipher)
    if cipher.organization_id:
      result = await self.request('POST', '/api/ciphers/create', json={'cipher': body, 'collectionIds': list(cipher.collection_ids)})
    else:
      result = await self.request('POST', '/api/ciphers', json=body)
    return _core.decrypt_cipher(result, keys)

  async def update_cipher(self, cipher: Cipher, *, strict: bool = False) -> Cipher:
    """Save changes to an item.

    Start from an item read from the server (``get_cipher``, ``sync``, a create result) and change it with
    ``dataclasses.replace``. The upload is built from the item's *current* server version: only the fields you
    changed are re-encrypted, every other field keeps its exact ciphertext, and the payload is decrypted and
    checked before it is sent. If the login password changed, the previous one goes to the password history.

    Args:
      cipher: The edited item.
      strict: Refuse if the item changed on the server in any way since it was read. By default only a change
        to one of the same fields counts as a conflict.

    Returns:
      The saved item, decrypted. If nothing changed, nothing is sent and the current server version is returned.

    Raises:
      ConflictError: The item changed on the server in a conflicting way (``strict``: in any way); re-read and
        retry. Nothing was sent.
      UnsafeWriteError: The change would overwrite data this library cannot interpret, would change ``id``,
        ``type`` or ``organization_id``, the item was not read from the server, or verification failed.
        Nothing was sent.
      ApiError: The server rejected the update.

    Example:
      ```python
      from dataclasses import replace
      item = await vw.get_cipher(item_id)
      item = await vw.update_cipher(replace(item, notes='rotated on 2026-11-28'))
      ```
    """
    if not cipher.id:
      raise VaultwardenError('cipher has no id; use create_cipher() for new items')
    keys = self._require_keys()
    current = await self.request('GET', f'/api/ciphers/{_seg(cipher.id)}')
    body = await _offload.arun_cpu(functools.partial(_merge.plan_update, strict=strict), cipher, current, keys, self._user_id())
    if body is None:
      return _core.decrypt_cipher(current, keys)
    return _core.decrypt_cipher(await self.request('PUT', f'/api/ciphers/{_seg(cipher.id)}', json=body), keys)

  async def _partial_update(self, item: ItemRef, *, folder_id: str | None, favorite: bool | None) -> Cipher:
    """Change folder and favorite without re-encrypting anything (works for read-only organization items too).

    Args:
      item: An item or its id.
      folder_id: The new folder id, or None to keep the current folder.
      favorite: The new favorite flag, or None to keep it.

    Returns:
      The updated item.
    """
    current = await self._resolve_cipher(item)
    body = {
      'folderId': folder_id if folder_id is not None else current.folder_id,
      'favorite': favorite if favorite is not None else current.favorite,
    }
    return _core.decrypt_cipher(await self.request('PUT', f'/api/ciphers/{_seg(current.id)}/partial', json=body), self._require_keys())

  async def trash(self, item: ItemRef) -> None:
    """Move an item to the trash. It can be restored with [restore][vaultwarden2.AsyncVaultwardenClient.restore].

    Args:
      item: The item, as object or id.

    Raises:
      ApiError: No such item, or no permission to delete it.
    """
    await self.request('PUT', f'/api/ciphers/{_seg(_item_id(item))}/delete')

  async def restore(self, item: ItemRef) -> Cipher:
    """Restore an item from the trash.

    Args:
      item: The item, as object or id.

    Returns:
      The restored item.

    Raises:
      ApiError: No such item in the trash.
    """
    return _core.decrypt_cipher(await self.request('PUT', f'/api/ciphers/{_seg(_item_id(item))}/restore'), self._require_keys())

  async def delete(self, item: ItemRef) -> None:
    """Delete an item permanently, without the trash. This cannot be undone.

    Args:
      item: The item, as object or id.

    Raises:
      ApiError: No such item, or no permission to delete it.
    """
    await self.request('DELETE', f'/api/ciphers/{_seg(_item_id(item))}')

  async def archive(self, item: ItemRef) -> Cipher:
    """Archive an item: it is kept, but hidden from normal listings and searches.

    Args:
      item: The item, as object or id.

    Returns:
      The archived item.

    Raises:
      ApiError: No such item.
    """
    return _core.decrypt_cipher(await self.request('PUT', f'/api/ciphers/{_seg(_item_id(item))}/archive'), self._require_keys())

  async def unarchive(self, item: ItemRef) -> Cipher:
    """Bring an archived item back to normal listings.

    Args:
      item: The item, as object or id.

    Returns:
      The item.

    Raises:
      ApiError: No such item.
    """
    return _core.decrypt_cipher(await self.request('PUT', f'/api/ciphers/{_seg(_item_id(item))}/unarchive'), self._require_keys())

  # ------------------------------------------------------------ bulk operations (reversible only)

  async def _validated_ids(self, items: Sequence[ItemRef], action: str, check: Callable[[Cipher], str | None]) -> list[str]:
    """Check every item before a bulk request; any problem means nothing is sent.

    The server applies bulk changes one by one and stops at the first error, leaving earlier items changed.

    Args:
      items: The items to act on.
      action: Name of the action, for error messages.
      check: Returns a problem description for an item that must not be included, or None.

    Returns:
      The item ids, in the given order.

    Raises:
      UnsafeWriteError: An item is listed twice, does not exist, is not accessible or fails ``check``.
    """
    if not items:
      return []
    ids = [_item_id(i) for i in items]
    if len(set(ids)) != len(ids):
      raise UnsafeWriteError(f'{action}: the same item is listed twice')
    current = {c.id: c for c in (await self.sync(include_archived=True)).ciphers}
    problems = []
    for item_id in ids:
      cipher = current.get(item_id)
      problem = 'not found or not accessible' if cipher is None else check(cipher)
      if problem:
        problems.append(f'{item_id}: {problem}')
    if problems:
      raise UnsafeWriteError(f'{action} refused, nothing was changed: ' + '; '.join(problems))
    return ids

  async def move_many(self, items: Sequence[ItemRef], folder: FolderRef | None) -> None:
    """Move several items to a folder, all or nothing.

    Every item is checked first; if any is missing or inaccessible, nothing is sent.

    Args:
      items: The items, as objects or ids.
      folder: The target folder (object, id or unique name), or None for no folder.

    Raises:
      UnsafeWriteError: An item failed the check; nothing was changed.
      VaultwardenError: The folder was not found.
    """
    folder_id = await self._resolve_folder(folder)
    ids = await self._validated_ids(items, 'move', lambda _: None)
    if ids:
      await self.request('POST', '/api/ciphers/move', json={'ids': ids, 'folderId': folder_id})

  async def trash_many(self, items: Sequence[ItemRef]) -> None:
    """Move several items to the trash, all or nothing.

    Args:
      items: The items, as objects or ids. None of them may already be in the trash or be read-only.

    Raises:
      UnsafeWriteError: An item failed the check; nothing was changed.
    """
    ids = await self._validated_ids(items, 'trash', lambda c: 'already in the trash' if c.is_deleted else None if c.edit else 'read-only')
    if ids:
      await self.request('PUT', '/api/ciphers/delete', json={'ids': ids})

  async def restore_many(self, items: Sequence[ItemRef]) -> None:
    """Restore several items from the trash, all or nothing.

    Args:
      items: The items, as objects or ids. All of them must be in the trash and none read-only.

    Raises:
      UnsafeWriteError: An item failed the check; nothing was changed.
    """
    ids = await self._validated_ids(items, 'restore', lambda c: 'not in the trash' if not c.is_deleted else None if c.edit else 'read-only')
    if ids:
      await self.request('PUT', '/api/ciphers/restore', json={'ids': ids})

  async def archive_many(self, items: Sequence[ItemRef]) -> None:
    """Archive several items, all or nothing.

    Args:
      items: The items, as objects or ids. None of them may be archived already or be in the trash.

    Raises:
      UnsafeWriteError: An item failed the check; nothing was changed.
    """
    ids = await self._validated_ids(items, 'archive', lambda c: 'already archived' if c.is_archived else 'in the trash' if c.is_deleted else None)
    if ids:
      await self.request('PUT', '/api/ciphers/archive', json={'ids': ids})

  async def unarchive_many(self, items: Sequence[ItemRef]) -> None:
    """Bring several archived items back, all or nothing.

    Args:
      items: The items, as objects or ids. All of them must be archived.

    Raises:
      UnsafeWriteError: An item failed the check; nothing was changed.
    """
    ids = await self._validated_ids(items, 'unarchive', lambda c: None if c.is_archived else 'not archived')
    if ids:
      await self.request('PUT', '/api/ciphers/unarchive', json={'ids': ids})

  async def create_folder(self, name: str) -> Folder:
    """Create a folder.

    Folders are stored flat. The web vault and the apps nest them by name: `Work/Clients` is shown inside `Work`.

    Args:
      name: The folder name (encrypted before upload). Use `/` to nest it under another folder.

    Returns:
      The created folder.
    """
    keys = self._require_keys()
    body = await self.request('POST', '/api/folders', json={'name': _merge.verified_encrypt(name, keys.user_key)})
    return _core.decrypt_folder(body, keys)

  async def rename_folder(self, folder: FolderRef, name: str) -> Folder:
    """Rename a folder.

    Only this folder changes. Sub-folders are separate folders named `<old name>/...`; they keep their names.

    Args:
      folder: The folder, as object, id or unique name.
      name: The new name.

    Returns:
      The renamed folder.

    Raises:
      VaultwardenError: The folder was not found or the name is ambiguous.
    """
    keys = self._require_keys()
    folder_id = await self._resolve_folder(folder)
    body = await self.request('PUT', f'/api/folders/{_seg(folder_id)}', json={'name': _merge.verified_encrypt(name, keys.user_key)})
    return _core.decrypt_folder(body, keys)

  async def delete_folder(self, folder: FolderRef) -> None:
    """Delete a folder. Its items are kept and moved to "no folder".

    Sub-folders (`<name>/...`) are separate folders and are not deleted.

    Args:
      folder: The folder, as object, id or unique name.

    Raises:
      VaultwardenError: The folder was not found or the name is ambiguous.
    """
    folder_id = await self._resolve_folder(folder)
    await self.request('DELETE', f'/api/folders/{_seg(folder_id)}')

  async def add_attachment(self, item: ItemRef, file_name: str, data: bytes) -> Cipher:
    """Encrypt a file and attach it to an item.

    The file gets its own key; key, name and content are checked before upload. If the upload fails for any
    reason (including timeouts and connection errors), the half-created attachment record is removed again.

    Args:
      item: The item, as object or id.
      file_name: The file name shown in the vault (encrypted).
      data: The file content.

    Returns:
      The item with the new attachment in ``attachments``.

    Raises:
      UnsafeWriteError: The encryption self-check failed; nothing was sent.
      ApiError: The server refused the attachment (for example storage limits or files over 525 MB).
    """
    keys = self._require_keys()
    cipher = await self._resolve_cipher(item)
    item_key = _core.cipher_key(JsonObject(cipher.raw), keys)
    request, encrypted = await _offload.arun_cpu(_prepare_attachment, data, file_name, item_key)
    meta = JsonObject(await self.request('POST', f'/api/ciphers/{_seg(cipher.id)}/attachment/v2', json=request))
    attachment_id = meta.get_str('attachmentId')
    if not attachment_id:
      raise ApiError(500, 'server returned no attachmentId')
    try:
      await self.request(
        'POST', f'/api/ciphers/{_seg(cipher.id)}/attachment/{_seg(attachment_id)}', files={'data': (request['fileName'], encrypted, 'application/octet-stream')}
      )
    except Exception:  # also timeouts and connection errors: never leave an attachment record without its file
      try:
        await self.request('DELETE', f'/api/ciphers/{_seg(cipher.id)}/attachment/{_seg(attachment_id)}')
      except Exception:  # noqa: BLE001 - the upload error is the one to report
        _core.log.warning('could not remove the incomplete attachment %s of item %s', attachment_id, cipher.id)
      raise
    return await self.get_cipher(cipher.id)

  async def download_attachment(self, item: ItemRef, attachment: Attachment | str) -> bytes:
    """Download and decrypt an attachment.

    Args:
      item: The item, as object or id.
      attachment: The attachment, as object (from ``item.attachments``) or id.

    Returns:
      The decrypted file content.

    Raises:
      ApiError: No such attachment.
      CryptoError: The file cannot be decrypted.
    """
    keys = self._require_keys()
    cipher = await self._resolve_cipher(item)
    attachment_id = attachment.id if isinstance(attachment, Attachment) else attachment
    meta = JsonObject(await self.request('GET', f'/api/ciphers/{_seg(cipher.id)}/attachment/{_seg(attachment_id)}'))
    url = meta.get_str('url')
    if not url:
      raise ApiError(500, 'server returned no attachment url')
    response = await self._http.get(url)
    _core.raise_for_status(response.status_code, None)
    item_key = _core.cipher_key(JsonObject(cipher.raw), keys)
    enc_key = meta.get_str('key')
    attachment_key = SymmetricKey.from_bytes(crypto.decrypt(enc_key, item_key)) if enc_key else item_key
    return await _offload.arun_cpu(crypto.decrypt_buffer, response.content, attachment_key)

  async def delete_attachment(self, item: ItemRef, attachment: Attachment | str) -> None:
    """Delete an attachment permanently.

    Args:
      item: The item, as object or id.
      attachment: The attachment, as object or id.

    Raises:
      ApiError: No such attachment.
    """
    attachment_id = attachment.id if isinstance(attachment, Attachment) else attachment
    await self.request('DELETE', f'/api/ciphers/{_seg(_item_id(item))}/attachment/{_seg(attachment_id)}')

  async def _create(
    self,
    cipher: Cipher,
    folder: FolderRef | None,
    fields: Mapping[str, str] | None,
    organization: OrganizationRef | None = None,
    collections: Sequence[CollectionRef] = (),
  ) -> Cipher:
    """Shared part of the ``create_*`` helpers: resolve references and create the item.

    Args:
      cipher: The prepared item.
      folder: Folder reference, or None.
      fields: Hidden custom fields to add, or None.
      organization: Organization reference, or None for a personal item.
      collections: Collection references for an organization item.

    Returns:
      The created item.

    Raises:
      VaultwardenError: An organization item without collections, or a reference was not found.
    """
    hidden = tuple(CustomField(name=k, value=v, type=FieldType.HIDDEN) for k, v in (fields or {}).items())
    org_id = await self._resolve_organization(organization) if organization is not None else None
    if org_id and not collections:
      raise VaultwardenError('organization items need at least one collection')
    return await self.create_cipher(
      replace(
        cipher,
        folder_id=await self._resolve_folder(folder),
        fields=cipher.fields + hidden,
        organization_id=org_id,
        collection_ids=tuple(_collection_id(c) for c in collections),
      )
    )

  async def create_login(
    self,
    name: str,
    *,
    username: str | None = None,
    password: str | None = None,
    uris: Sequence[str | LoginUri] = (),
    totp: str | None = None,
    notes: str | None = None,
    folder: FolderRef | None = None,
    favorite: bool = False,
    organization: OrganizationRef | None = None,
    collections: Sequence[CollectionRef] = (),
    fields: Mapping[str, str] | None = None,
    reprompt: bool = False,
  ) -> Cipher:
    """Create a login item.

    Args:
      name: The item name.
      username: The username.
      password: The password.
      uris: Websites or apps the login belongs to: plain strings, or
        [LoginUri][vaultwarden2.models.LoginUri] to set a match rule.
      totp: A TOTP seed (base32 secret, ``otpauth://totp/...`` or ``steam://...``), see
        [Login.totp_code][vaultwarden2.models.Login.totp_code].
      notes: Free-text notes (encrypted).
      folder: The folder to put the item in, as [Folder][vaultwarden2.models.Folder], id or unique name.
        None (the default) means no folder.
      favorite: Mark the item as favorite.
      organization: Create the item in this organization (object, id or unique name) instead of the personal vault.
        Requires ``collections``.
      collections: Collections of ``organization`` to put the item in (objects or ids); at least one if ``organization`` is set.
      fields: Extra values as ``{name: value}``, stored as hidden custom fields.
      reprompt: Require the master password again before the password is shown in the official apps.

    Returns:
      The created item, decrypted, as stored on the server (with its id).

    Raises:
      VaultwardenError: The folder or organization was not found, or an organization item has no collection.
      UnsafeWriteError: The payload failed verification before upload; nothing was sent.
      ApiError: The server rejected the item.

    Example:
      ```python
      await vw.create_login('GitHub', username='alice', password=secret, uris=['https://github.com'], folder='Work')
      ```
    """
    login = Login(username=username, password=password, totp=totp, uris=tuple(u if isinstance(u, LoginUri) else LoginUri(uri=u) for u in uris))
    cipher = Cipher(
      type=CipherType.LOGIN,
      name=name,
      notes=notes,
      favorite=favorite,
      login=login,
      reprompt=RepromptType.PASSWORD if reprompt else RepromptType.NONE,
    )
    return await self._create(cipher, folder, fields, organization, collections)

  async def create_note(
    self,
    name: str,
    notes: str,
    *,
    folder: FolderRef | None = None,
    favorite: bool = False,
    organization: OrganizationRef | None = None,
    collections: Sequence[CollectionRef] = (),
    fields: Mapping[str, str] | None = None,
  ) -> Cipher:
    """Create a secure note.

    Args:
      name: The item name.
      notes: The note text (encrypted).
      folder: The folder to put the item in, as [Folder][vaultwarden2.models.Folder], id or unique name.
        None (the default) means no folder.
      favorite: Mark the item as favorite.
      organization: Create the item in this organization (object, id or unique name) instead of the personal vault.
        Requires ``collections``.
      collections: Collections of ``organization`` to put the item in (objects or ids); at least one if ``organization`` is set.
      fields: Extra values as ``{name: value}``, stored as hidden custom fields.

    Returns:
      The created item, decrypted, as stored on the server (with its id).

    Raises:
      VaultwardenError: The folder or organization was not found, or an organization item has no collection.
      UnsafeWriteError: The payload failed verification before upload; nothing was sent.
      ApiError: The server rejected the item.
    """
    cipher = Cipher(type=CipherType.SECURE_NOTE, name=name, notes=notes, favorite=favorite, secure_note_type=0)
    return await self._create(cipher, folder, fields, organization, collections)

  async def create_card(
    self,
    name: str,
    *,
    cardholder_name: str | None = None,
    brand: str | None = None,
    number: str | None = None,
    exp_month: str | None = None,
    exp_year: str | None = None,
    code: str | None = None,
    notes: str | None = None,
    folder: FolderRef | None = None,
    favorite: bool = False,
    organization: OrganizationRef | None = None,
    collections: Sequence[CollectionRef] = (),
  ) -> Cipher:
    """Create a payment card item.

    Args:
      name: The item name.
      cardholder_name: The name on the card.
      brand: The card brand, for example ``'Visa'``.
      number: The card number.
      exp_month: The expiry month, for example ``'12'``.
      exp_year: The expiry year, for example ``'2030'``.
      code: The security code (CVV).
      notes: Free-text notes (encrypted).
      folder: The folder to put the item in, as [Folder][vaultwarden2.models.Folder], id or unique name.
        None (the default) means no folder.
      favorite: Mark the item as favorite.
      organization: Create the item in this organization (object, id or unique name) instead of the personal vault.
        Requires ``collections``.
      collections: Collections of ``organization`` to put the item in (objects or ids); at least one if ``organization`` is set.

    Returns:
      The created item, decrypted, as stored on the server (with its id).

    Raises:
      VaultwardenError: The folder or organization was not found, or an organization item has no collection.
      UnsafeWriteError: The payload failed verification before upload; nothing was sent.
      ApiError: The server rejected the item.
    """
    card = Card(cardholder_name=cardholder_name, brand=brand, number=number, exp_month=exp_month, exp_year=exp_year, code=code)
    return await self._create(Cipher(type=CipherType.CARD, name=name, notes=notes, favorite=favorite, card=card), folder, None, organization, collections)

  async def create_identity(
    self,
    name: str,
    *,
    notes: str | None = None,
    folder: FolderRef | None = None,
    favorite: bool = False,
    organization: OrganizationRef | None = None,
    collections: Sequence[CollectionRef] = (),
    **identity: str | None,
  ) -> Cipher:
    """Create an identity item.

    Args:
      name: The item name.
      notes: Free-text notes (encrypted).
      folder: The folder to put the item in, as [Folder][vaultwarden2.models.Folder], id or unique name.
        None (the default) means no folder.
      favorite: Mark the item as favorite.
      organization: Create the item in this organization (object, id or unique name) instead of the personal vault.
        Requires ``collections``.
      collections: Collections of ``organization`` to put the item in (objects or ids); at least one if ``organization`` is set.
      **identity: Identity fields by name, see [Identity][vaultwarden2.models.Identity]
        (``first_name``, ``last_name``, ``email``, ``phone``, ``address1``, ...).

    Returns:
      The created item, decrypted, as stored on the server (with its id).

    Raises:
      VaultwardenError: The folder or organization was not found, or an organization item has no collection.
      UnsafeWriteError: The payload failed verification before upload; nothing was sent.
      ApiError: The server rejected the item.
      TypeError: An unknown identity field was passed.
    """
    cipher = Cipher(type=CipherType.IDENTITY, name=name, notes=notes, favorite=favorite, identity=Identity(**identity))
    return await self._create(cipher, folder, None, organization, collections)

  async def create_ssh_key(
    self,
    name: str,
    *,
    private_key: str,
    public_key: str | None = None,
    key_fingerprint: str | None = None,
    notes: str | None = None,
    folder: FolderRef | None = None,
    favorite: bool = False,
    organization: OrganizationRef | None = None,
    collections: Sequence[CollectionRef] = (),
  ) -> Cipher:
    """Create an SSH key item.

    The server and the official clients need all three of private key, public key and fingerprint; the latter
    two are derived from the private key when not given.

    Args:
      name: The item name.
      private_key: The private key (OpenSSH or PEM format, unencrypted).
      public_key: The public key in OpenSSH format. Derived from ``private_key`` if omitted.
      key_fingerprint: The ``SHA256:...`` fingerprint. Derived from ``private_key`` if omitted.
      notes: Free-text notes (encrypted).
      folder: The folder to put the item in, as [Folder][vaultwarden2.models.Folder], id or unique name.
        None (the default) means no folder.
      favorite: Mark the item as favorite.
      organization: Create the item in this organization (object, id or unique name) instead of the personal vault.
        Requires ``collections``.
      collections: Collections of ``organization`` to put the item in (objects or ids); at least one if ``organization`` is set.

    Returns:
      The created item, decrypted, as stored on the server (with its id).

    Raises:
      VaultwardenError: The folder or organization was not found, or an organization item has no collection.
      UnsafeWriteError: The payload failed verification before upload; nothing was sent.
      ApiError: The server rejected the item.
      CryptoError: The private key cannot be parsed and ``public_key``/``key_fingerprint`` were not given.
    """
    if public_key is None or key_fingerprint is None:
      derived_public, derived_fingerprint = crypto.ssh_public_key_and_fingerprint(private_key)
      public_key = public_key or derived_public
      key_fingerprint = key_fingerprint or derived_fingerprint
    ssh_key = SshKey(private_key=private_key, public_key=public_key, key_fingerprint=key_fingerprint)
    return await self._create(
      Cipher(type=CipherType.SSH_KEY, name=name, notes=notes, favorite=favorite, ssh_key=ssh_key), folder, None, organization, collections
    )

  async def set_password(self, item: ItemRef, password: str) -> Cipher:
    """Change the password of a login item; the old password goes to the password history.

    Args:
      item: The item, as object or id.
      password: The new password.

    Returns:
      The updated item.

    Raises:
      VaultwardenError: The item is not a login.
      ConflictError: The item changed on the server in the meantime; nothing was sent.
    """
    cipher = await self._resolve_cipher(item)
    if cipher.login is None:
      raise VaultwardenError('item is not a login')
    return await self.update_cipher(replace(cipher, login=replace(cipher.login, password=password)))

  async def rename(self, item: ItemRef, name: str) -> Cipher:
    """Rename an item.

    Args:
      item: The item, as object or id.
      name: The new name.

    Returns:
      The updated item.

    Raises:
      ConflictError: The name changed on the server in the meantime; nothing was sent.
    """
    return await self.update_cipher(replace(await self._resolve_cipher(item), name=name))

  async def move(self, item: ItemRef, folder: FolderRef | None) -> Cipher:
    """Move an item to a folder. Nothing is re-encrypted.

    Args:
      item: The item, as object or id.
      folder: The target folder (object, id or unique name), or None for no folder.

    Returns:
      The updated item.

    Raises:
      VaultwardenError: The folder was not found or the name is ambiguous.
    """
    folder_id = await self._resolve_folder(folder)
    current = await self._resolve_cipher(item)
    body = {'folderId': folder_id, 'favorite': current.favorite}
    return _core.decrypt_cipher(await self.request('PUT', f'/api/ciphers/{_seg(current.id)}/partial', json=body), self._require_keys())

  async def set_favorite(self, item: ItemRef, *, favorite: bool = True) -> Cipher:
    """Mark or unmark an item as favorite. Nothing is re-encrypted.

    Args:
      item: The item, as object or id.
      favorite: True to mark, False to unmark.

    Returns:
      The updated item.
    """
    return await self._partial_update(item, folder_id=None, favorite=favorite)


def _prepare_attachment(data: bytes, file_name: str, item_key: SymmetricKey) -> tuple[dict[str, Any], bytes]:
  """Encrypt a file for upload and check that key, name and content decrypt back (CPU-heavy for large files).

  Args:
    data: The file content.
    file_name: The file name.
    item_key: The key of the item the file is attached to.

  Returns:
    ``(request, encrypted)``: the attachment request body and the encrypted file.
  """
  attachment_key = SymmetricKey.generate()
  encrypted = crypto.encrypt_buffer(data, attachment_key)
  request = _encode.encode_attachment_request(file_name, len(encrypted), attachment_key, item_key)
  _merge.verify_attachment(request, encrypted, data, file_name, item_key)
  return request, encrypted
