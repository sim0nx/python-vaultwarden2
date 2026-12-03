# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""The public Vaultwarden client."""

from __future__ import annotations

import functools
from typing import TYPE_CHECKING

from vaultwarden2 import _offload, dump
from vaultwarden2.errors import CryptoError

if TYPE_CHECKING:
  import os

  from vaultwarden2.dump import Argon2Params, Compressor
  from vaultwarden2.models import OrganizationRef

from . import organizations as _organizations_mod


class AsyncVaultwardenClient(_organizations_mod.AsyncOrganizationsMixin):
  """Client for a Vaultwarden server: everything a user can do in the web vault.

  All encryption happens on this machine; the server only sees ciphertext and the login hash. Create the client,
  then log in with one of the two methods; both also unlock the vault, so decrypted items are available right away:

  * [login_password][vaultwarden2.AsyncVaultwardenClient.login_password]``(email, password)``: email and master
    password. Accounts with two-step login raise [TwoFactorRequiredError][vaultwarden2.TwoFactorRequiredError];
    call again with ``two_factor_token=<code>``.
  * [login_api_key][vaultwarden2.AsyncVaultwardenClient.login_api_key]``(client_id, client_secret, password)``:
    the personal API key (from the web vault, or
    [get_api_key][vaultwarden2.AsyncVaultwardenClient.get_api_key]) plus the master password, which is still
    needed to decrypt the vault. Suited for automation.

  Use the client as a context manager, or call ``close()`` when done.

  Args:
    base_url: Address of the server, for example ``https://vault.example.org``. Plain ``http://`` to anything
      but localhost triggers an [InsecureTransportWarning][vaultwarden2.InsecureTransportWarning].
    timeout: Timeout for every HTTP request, in seconds.
    verify: Verify the server's TLS certificate. Only disable for local testing.
    device: How this client appears in the account's device list. Pass the same
      [Device][vaultwarden2.Device] on every run so repeated runs count as one device and do not trigger
      "new device" notifications. Defaults to a new random device.
    http_client: A preconfigured httpx2 client (proxies, custom transports). Its ``base_url`` must point at the
      server; it is closed together with this client.

  Examples:
    Email and master password, with the two-step login fallback:

    ```python
    import os
    from vaultwarden2 import AsyncVaultwardenClient, TwoFactorRequiredError

    async with AsyncVaultwardenClient('https://vault.example.org') as vw:
      try:
        await vw.login_password('me@example.org', os.environ['VW_PASSWORD'])
      except TwoFactorRequiredError:
        await vw.login_password('me@example.org', os.environ['VW_PASSWORD'], two_factor_token=input('code: '))
      for item in await vw.search('github'):
        print(item.name, item.login.username if item.login else '')
    ```

    Personal API key plus master password, for scripts and services (no two-step prompt):

    ```python
    import os
    from vaultwarden2 import AsyncVaultwardenClient

    async with AsyncVaultwardenClient('https://vault.example.org') as vw:
      await vw.login_api_key(
        os.environ['VW_CLIENT_ID'],      # 'user.<uuid>'
        os.environ['VW_CLIENT_SECRET'],
        os.environ['VW_PASSWORD'],       # still needed to decrypt the vault
      )
      item = await vw.create_login('Example', username='alice', password='s3cr3t', uris=['https://example.org'])
    ```
  """

  async def dump_vault(
    self,
    path: str | os.PathLike[str],
    passphrase: str,
    *,
    compressor: Compressor | None = None,
    argon2: Argon2Params | None = None,
    allow_incomplete: bool = False,
  ) -> None:
    """Write the personal vault to an encrypted, compressed backup file.

    Contains the folders and personal items (archived ones included, items in the trash excluded) in the
    JSON export format, compressed and encrypted with a key derived from ``passphrase``. Read it back with
    [load_dump][vaultwarden2.dump.load_dump]. See [vaultwarden2.dump][] for the file format.

    Args:
      path: The file to create. It must not exist yet; it is created with mode ``0600``.
      passphrase: The passphrase protecting the file. It is the only protection: use a long one.
      compressor: Compression module or object with ``compress``/``decompress`` (``gzip``, ``bz2``, ``lzma``,
        ...). Defaults to zstd when available, else lzma.
      argon2: Cost of the passphrase key derivation. Defaults to RFC 9106 parameters (64 MiB, 3 passes).
      allow_incomplete: Write the file even if some objects cannot be decrypted (they are missing from it).
        By default nothing is written then.

    Raises:
      FileExistsError: ``path`` exists already.
      CryptoError: The passphrase is empty, ``argon2`` is out of range, or something in the vault cannot be
        decrypted (and ``allow_incomplete`` is False); nothing was written.
    """
    vault = await self.sync(include_archived=True)  # a backup must not drop archived items
    if vault.undecryptable and not allow_incomplete:
      raise CryptoError(
        f'cannot decrypt {", ".join(vault.undecryptable)}; the backup would be incomplete, nothing was written (pass allow_incomplete=True to write it anyway)'
      )
    await _offload.arun_cpu(functools.partial(dump.write_dump, compressor=compressor, argon2=argon2), vault, path, passphrase)

  async def dump_organization(
    self,
    organization: OrganizationRef,
    path: str | os.PathLike[str],
    passphrase: str,
    *,
    compressor: Compressor | None = None,
    argon2: Argon2Params | None = None,
  ) -> None:
    """Write an organization's collections and items to an encrypted, compressed backup file.

    Args:
      organization: The organization, as object, id or unique name.
      path: The file to create. It must not exist yet; it is created with mode ``0600``.
      passphrase: The passphrase protecting the file.
      compressor: Compression module or object with ``compress``/``decompress``. Defaults to zstd when
        available, else lzma.
      argon2: Cost of the passphrase key derivation. Defaults to RFC 9106 parameters.

    Raises:
      FileExistsError: ``path`` exists already.
      CryptoError: The passphrase is empty, ``argon2`` is out of range, or an item cannot be decrypted.
    """
    export = await self.export_organization(organization)
    await _offload.arun_cpu(functools.partial(dump.write_dump, compressor=compressor, argon2=argon2), export, path, passphrase)
