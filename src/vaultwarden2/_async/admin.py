# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Server administration through the vaultwarden admin panel.

Authentication is the server's admin token (``ADMIN_TOKEN``); the panel answers with a session cookie that the
client renews automatically when it expires. No vault keys are involved.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import TYPE_CHECKING, Any, Self

import httpx2

from vaultwarden2 import _core, _offload
from vaultwarden2._compat import override
from vaultwarden2._json import JsonObject
from vaultwarden2.errors import AuthenticationError, UnsafeWriteError, VaultwardenError
from vaultwarden2.models import AdminMembership, AdminOrganization, AdminUser, MemberStatus, OrganizationUserType

from .base import DEFAULT_TIMEOUT, _body, _check_path, _seg, _warn_if_plaintext

if TYPE_CHECKING:
  from collections.abc import Mapping
  from types import TracebackType

  from vaultwarden2.models import AdminOrganizationRef, AdminUserRef

REPLACE_ALL_SETTINGS = 'replace-all-settings'
"""Confirmation value for :meth:`AsyncVaultwardenAdmin.set_config`."""
_CONFIG_KEY = re.compile(r'^_?[a-z][a-z0-9_]*$')


def _admin_datetime(value: str | None) -> datetime | None:
  """Parse a date as the admin panel formats it (``2026-11-28 02:25:26 +00:00``).

  Args:
    value: The date string, or None.

  Returns:
    The timezone-aware datetime, or None if missing or ambiguous (no offset).
  """
  if not value:
    return None
  try:
    return datetime.strptime(value, '%Y-%m-%d %H:%M:%S %z')
  except ValueError:
    pass
  try:
    parsed = datetime.fromisoformat(value)
  except ValueError:
    _core.log.warning('cannot interpret admin date %r', value)
    return None
  return parsed if parsed.tzinfo else None  # a date without offset would be ambiguous


def _role(value: int | None) -> OrganizationUserType | int | None:
  """An organization role number as enum member (unknown numbers stay ints).

  Args:
    value: The role number, or None.

  Returns:
    The role.
  """
  try:
    return OrganizationUserType(value) if value is not None else None
  except ValueError:
    return value


def parse_admin_user(raw: Any) -> AdminUser:
  """Build an [AdminUser][vaultwarden2.models.AdminUser] from an entry of ``/admin/users``.

  Unexpected fields are logged on the ``vaultwarden2`` logger.

  Args:
    raw: The user JSON object.

  Returns:
    The user.
  """
  obj = JsonObject(raw, path=f'admin user {raw.get("id") if isinstance(raw, dict) else "?"}')
  memberships = []
  for o in obj.objs('organizations'):
    status = o.get_int('status')
    try:
      parsed_status: MemberStatus | int | None = MemberStatus(status) if status is not None else None
    except ValueError:
      parsed_status = status
    memberships.append(
      AdminMembership(
        organization_id=o.get_str('id') or '',
        name=o.get_str('name'),
        type=_role(o.get_int('type')),
        status=parsed_status,
        enabled=o.get_bool('enabled', default=True),
      )
    )
  for issue in obj.issues:
    _core.log.warning('cannot interpret server data: %s', issue)
  return AdminUser(
    id=obj.get_str('id') or '',
    email=obj.get_str('email') or '',
    name=obj.get_str('name'),
    enabled=obj.get_bool('userEnabled', default=True),
    email_verified=obj.get_bool('emailVerified'),
    two_factor_enabled=obj.get_bool('twoFactorEnabled'),
    created_at=_admin_datetime(obj.get_str('createdAt')),
    last_active=_admin_datetime(obj.get_str('lastActive')),
    organizations=tuple(memberships),
    raw=obj.raw,
  )


class AsyncVaultwardenAdmin:
  """Client for the vaultwarden admin panel (server administration).

  Separate from the user client: it authenticates with the server's admin token, never with user credentials,
  and needs no vault keys. It logs in on first use and again when the admin session expires (20 minutes by
  default). The token is never shown in ``repr()``. [AsyncVaultwardenAdmin][vaultwarden2.AsyncVaultwardenAdmin]
  and ``VaultwardenAdmin`` have the same methods.

  Args:
    base_url: Address of the server, for example ``https://vault.example.org``.
    admin_token: The server's ``ADMIN_TOKEN``. Pass the plain token, also when the server stores it as an
      Argon2 hash.
    timeout: Timeout for every HTTP request, in seconds.
    verify: Verify the server's TLS certificate. Only disable for local testing.
    http_client: A preconfigured httpx2 client; its ``base_url`` must point at the server.

  Example:
    ```python
    import os
    from vaultwarden2 import AsyncVaultwardenAdmin

    async with AsyncVaultwardenAdmin('https://vault.example.org', os.environ['VW_ADMIN_TOKEN']) as admin:
      for user in await admin.users():
        print(user.email, user.enabled, user.last_active)
      await admin.disable_user('former.employee@example.org')
    ```
  """

  def __init__(
    self,
    base_url: str,
    admin_token: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    verify: bool = True,
    http_client: httpx2.AsyncClient | None = None,
  ) -> None:
    self.base_url = base_url.rstrip('/')
    _warn_if_plaintext(self.base_url)
    self._token = admin_token
    self._http = http_client or httpx2.AsyncClient(base_url=self.base_url, timeout=timeout, verify=verify)
    self._logged_in = False
    self._login_lock = _offload.new_async_lock()

  @override
  def __repr__(self) -> str:
    """Show the server address, never the admin token.

    Returns:
      ``AsyncVaultwardenAdmin('<base_url>')``.
    """
    return f'{type(self).__name__}({self.base_url!r})'

  async def close(self) -> None:
    """Close the connection pool. The client cannot be used afterwards."""
    await self._http.aclose()

  async def __aenter__(self) -> Self:
    """Use the client as a context manager that closes it on exit.

    Returns:
      The client itself.
    """
    return self

  async def __aexit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
    """Close the client when leaving the ``with`` block.

    Args:
      exc_type: Type of the exception that ended the block, if any.
      exc: The exception that ended the block, if any.
      tb: Its traceback, if any.
    """
    await self.close()

  # ------------------------------------------------------------ session

  async def login(self) -> None:
    """Start an admin session. Done automatically on first use and when the session expires.

    Raises:
      AuthenticationError: Wrong admin token, or the admin panel is disabled on the server.
      RateLimitError: Too many login attempts.
    """
    response = await self._http.post('/admin', data={'token': self._token}, headers={'Accept': 'text/html'})
    if response.status_code == httpx2.codes.TOO_MANY_REQUESTS:
      _core.raise_for_status(response.status_code, None)
    if response.status_code != httpx2.codes.OK or 'VW_ADMIN' not in self._http.cookies:
      raise AuthenticationError('admin login failed (wrong admin token, or the admin panel is disabled)')
    self._logged_in = True

  async def logout(self) -> None:
    """End the admin session. The next call logs in again."""
    await self._http.get('/admin/logout')
    self._http.cookies.clear()
    self._logged_in = False

  async def _request(self, method: str, path: str, *, json: Any = None, accept_json: bool = True) -> Any:
    """Send a request to the admin panel, logging in (again) when needed.

    Args:
      method: HTTP method.
      path: Path below ``/admin``.
      json: Request body, sent as JSON.
      accept_json: Ask for a JSON answer.

    Returns:
      The decoded response.

    Raises:
      VaultwardenError: ``path`` contains a ``.`` or ``..`` segment; nothing was sent.
      AuthenticationError: The session was rejected even after logging in again.
      ApiError: Any other non-2xx answer.
    """
    _check_path(path)
    for attempt in range(2):
      if not self._logged_in:
        async with self._login_lock:
          if not self._logged_in:  # ty: ignore[redundant-condition-strict] - another caller may have logged in meanwhile
            await self.login()
      headers = {'Accept': 'application/json'} if accept_json else {}
      response = await self._http.request(method, f'/admin{path}', json=json, headers=headers)
      if response.status_code == httpx2.codes.UNAUTHORIZED and attempt == 0:
        self._logged_in = False  # session expired: log in again once
        continue
      body = _body(response)
      if response.status_code == httpx2.codes.UNAUTHORIZED:
        raise AuthenticationError('admin session rejected')
      _core.raise_for_status(response.status_code, body if not (isinstance(body, str) and body.lstrip().startswith('<')) else None)
      return body
    raise VaultwardenError('unreachable')  # pragma: no cover

  async def _post(self, path: str, json: Any = None) -> Any:
    # The admin endpoints require a JSON content type even without a body.
    """POST to the admin panel; the endpoints require a JSON body, so an empty one is sent if none is given.

    Args:
      path: Path below ``/admin``.
      json: Request body.

    Returns:
      The decoded response.
    """
    return await self._request('POST', path, json=json if json is not None else {})

  # ------------------------------------------------------------ users

  async def users(self) -> list[AdminUser]:
    """All user accounts.

    Returns:
      The users, with status, two-step login state, dates and organization memberships.
    """
    body = await self._request('GET', '/users')
    return [parse_admin_user(u) for u in (body if isinstance(body, list) else [])]

  async def get_user(self, user: AdminUserRef) -> AdminUser:
    """One user account.

    Args:
      user: The user, as [AdminUser][vaultwarden2.models.AdminUser], user id or email address.

    Returns:
      The user.

    Raises:
      ApiError: No such user.
    """
    if isinstance(user, AdminUser):
      user = user.id
    if '@' in user:
      return parse_admin_user(await self._request('GET', f'/users/by-mail/{_seg(user)}'))
    return parse_admin_user(await self._request('GET', f'/users/{_seg(user)}'))

  async def _user_id(self, user: AdminUserRef) -> str:
    """Turn a user reference into an id.

    Args:
      user: A user, id or email.

    Returns:
      The user id.
    """
    if isinstance(user, AdminUser):
      return user.id
    return (await self.get_user(user)).id if '@' in user else user

  async def invite_user(self, email: str) -> AdminUser:
    """Invite a new user; they finish the registration themselves.

    Args:
      email: The address to invite.

    Returns:
      The invited (not yet registered) user.

    Raises:
      ApiError: The user exists already, or invitations are disabled.
    """
    return parse_admin_user(await self._post('/invite', {'email': email}))

  async def resend_invite(self, user: AdminUserRef) -> None:
    """Send the invitation mail again.

    On a server that sends no emails (neither ``SMTP_HOST`` nor ``USE_SENDMAIL`` configured) this does nothing (and reports no error).

    Args:
      user: The user, as [AdminUser][vaultwarden2.models.AdminUser], user id or email address.

    Raises:
      ApiError: No such user, or the user already finished the registration.
    """
    await self._post(f'/users/{_seg(await self._user_id(user))}/invite/resend')

  async def disable_user(self, user: AdminUserRef) -> None:
    """Block a user from logging in. All data is kept; undo with ``enable_user``.

    All the user's sessions end and their devices are removed from the device list.

    Args:
      user: The user, as [AdminUser][vaultwarden2.models.AdminUser], user id or email address.
    """
    await self._post(f'/users/{_seg(await self._user_id(user))}/disable')

  async def enable_user(self, user: AdminUserRef) -> None:
    """Allow a disabled user to log in again.

    Args:
      user: The user, as [AdminUser][vaultwarden2.models.AdminUser], user id or email address.
    """
    await self._post(f'/users/{_seg(await self._user_id(user))}/enable')

  async def deauthorize_user(self, user: AdminUserRef) -> None:
    """Log a user out of every device and remove all their devices from the device list.

    Args:
      user: The user, as [AdminUser][vaultwarden2.models.AdminUser], user id or email address.
    """
    await self._post(f'/users/{_seg(await self._user_id(user))}/deauth')

  async def remove_two_factor(self, user: AdminUserRef) -> None:
    """Remove all two-step login methods of a user, for example after a lost authenticator.

    Organizations that require two-step login revoke the user's membership, as for any account without it.

    Args:
      user: The user, as [AdminUser][vaultwarden2.models.AdminUser], user id or email address.
    """
    await self._post(f'/users/{_seg(await self._user_id(user))}/remove-2fa')

  async def delete_user(self, user: AdminUserRef) -> None:
    """Delete a user and all their personal data. This cannot be undone.

    Args:
      user: The user, as [AdminUser][vaultwarden2.models.AdminUser], user id or email address.
    """
    await self._post(f'/users/{_seg(await self._user_id(user))}/delete')

  async def set_organization_role(self, user: AdminUserRef, organization: AdminOrganizationRef, role: OrganizationUserType) -> None:
    """Change a user's role in an organization.

    Args:
      user: The user, as [AdminUser][vaultwarden2.models.AdminUser], user id or email address.
      organization: The organization, as [AdminOrganization][vaultwarden2.models.AdminOrganization], id or
        unique name.
      role: The new role.

    Raises:
      ApiError: The user is not a member, or the change would demote the last owner.
    """
    # this endpoint expects snake_case keys
    payload = {'user_type': int(role), 'user_uuid': await self._user_id(user), 'org_uuid': await self._organization_id(organization)}
    await self._post('/users/org_type', payload)

  # ------------------------------------------------------------ organizations

  async def organizations(self) -> list[AdminOrganization]:
    """All organizations, with their members and roles.

    The admin panel has no organization list in JSON, so the organizations are collected from the users'
    memberships. Organizations without any member (vaultwarden does not create those normally) are not listed.

    Returns:
      The organizations.
    """
    by_id: dict[str, tuple[str | None, list[tuple[AdminUser, OrganizationUserType | int | None]]]] = {}
    for user in await self.users():
      for membership in user.organizations:
        entry = by_id.setdefault(membership.organization_id, (membership.name, []))
        entry[1].append((user, membership.type))
    return [AdminOrganization(id=org_id, name=name, members=tuple(members)) for org_id, (name, members) in by_id.items()]

  async def _organization_id(self, organization: AdminOrganizationRef) -> str:
    """Turn an organization reference into an id.

    Args:
      organization: An organization, its id or its unique name.

    Returns:
      The organization id.

    Raises:
      VaultwardenError: Not found, or the name is ambiguous.
    """
    if isinstance(organization, AdminOrganization):
      return organization.id
    orgs = await self.organizations()
    if any(o.id == organization for o in orgs):
      return organization
    matches = [o.id for o in orgs if o.name == organization]
    if len(matches) != 1:
      raise VaultwardenError(f'organization {organization!r} not found' if not matches else f'organization name {organization!r} is ambiguous; pass the id')
    return matches[0]

  async def delete_organization(self, organization: AdminOrganizationRef) -> None:
    """Delete an organization with all its items and collections. This cannot be undone.

    Args:
      organization: The organization, as object, id or unique name.

    Raises:
      VaultwardenError: The organization was not found or the name is ambiguous.
    """
    await self._post(f'/organizations/{_seg(await self._organization_id(organization))}/delete')

  # ------------------------------------------------------------ server

  async def diagnostics_config(self) -> dict[str, Any]:
    """The server configuration as in the support report. Secrets are masked.

    Returns:
      The settings by name (snake_case keys).
    """
    body = await self._request('GET', '/diagnostics/config')
    return body if isinstance(body, dict) else {}

  async def set_config(self, settings: Mapping[str, Any], *, confirm: str) -> None:
    """Replace **all** settings saved through the admin panel. Destructive.

    The server stores exactly what is sent: every saved setting not included here is removed (it falls back to the
    environment or default value), including secrets such as the SMTP password, which ``diagnostics_config`` masks
    and therefore cannot provide. Settings from environment variables are not affected. The server validates the
    result and rejects invalid configurations.

    Args:
      settings: The complete set of panel settings, with snake_case keys as in vaultwarden's ``config.json``.
      confirm: Must be ``'replace-all-settings'``.

    Raises:
      UnsafeWriteError: ``confirm`` is missing or wrong, or a key is not a vaultwarden setting name; nothing was
        sent.
      ApiError: The server rejected the configuration.
    """
    if confirm != REPLACE_ALL_SETTINGS:
      raise UnsafeWriteError(f"set_config replaces all saved settings; pass confirm='{REPLACE_ALL_SETTINGS}' to proceed")
    bad = [k for k in settings if not _CONFIG_KEY.match(k)]
    if bad:
      raise UnsafeWriteError(f'not vaultwarden config keys (snake_case expected): {bad}; nothing sent')
    await self._post('/config', dict(settings))

  async def backup_database(self) -> str:
    """Ask the server to back up its SQLite database. The backup file stays on the server.

    Only SQLite servers support this. The server names backups by the second (``db_YYYYMMDD_HHMMSS``), so a
    second backup within the same second fails.

    Returns:
      The server's message, including the backup file name.

    Raises:
      ApiError: Not an SQLite server, or the backup failed.
    """
    body = await self._post('/config/backup_db')
    return body if isinstance(body, str) else ''
