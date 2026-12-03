# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Shared fixtures.

Integration tests (``@pytest.mark.integration``) talk to the server at ``VW_TEST_URL``
(default ``http://127.0.0.1:8080``, see docker-compose.yml) and are skipped when it is unreachable,
unless ``VW_REQUIRE_SERVER=1`` (set in CI), which turns the skip into a failure.
"""

from __future__ import annotations

import functools
import inspect
import os
from typing import TYPE_CHECKING, Any, Self, cast

import anyio.from_thread
import httpx2
import pytest

from vaultwarden2 import AsyncVaultwardenAdmin, AsyncVaultwardenClient, VaultwardenAdmin, VaultwardenClient

if TYPE_CHECKING:
  from collections.abc import Callable, Iterator

  Connect = Callable[..., VaultwardenClient]

VW_TEST_URL = os.environ.get('VW_TEST_URL', 'http://127.0.0.1:8080')


@pytest.fixture(scope='session')
def anyio_backend() -> str:
  return 'asyncio'


def _server_alive(url: str) -> bool:
  try:
    return httpx2.get(f'{url}/alive', timeout=2.0).status_code == httpx2.codes.OK
  except httpx2.HTTPError:
    return False


@pytest.fixture(scope='session')
def vw_url() -> str:
  if not _server_alive(VW_TEST_URL):
    if os.environ.get('VW_REQUIRE_SERVER') == '1':  # CI: a missing server is a failure, not a skip
      pytest.fail(f'no vaultwarden server at {VW_TEST_URL}')
    pytest.skip(f'no vaultwarden server at {VW_TEST_URL} (run: docker compose up -d)')
  return VW_TEST_URL


class AsyncAdapter:
  """Drives an AsyncVaultwardenClient through an anyio blocking portal, exposing the sync client's interface.

  Lets every integration scenario run against both clients.
  """

  def __init__(self, portal: anyio.from_thread.BlockingPortal, client: AsyncVaultwardenClient | AsyncVaultwardenAdmin) -> None:
    self._portal = portal
    self._client = client

  def __getattr__(self, name: str) -> Any:
    attr = getattr(self._client, name)
    if inspect.iscoroutinefunction(attr):
      return lambda *args, **kwargs: self._portal.call(functools.partial(attr, *args, **kwargs))
    return attr

  def close(self) -> None:
    self._portal.call(self._client.close)

  def __enter__(self) -> Self:
    return self

  def __exit__(self, *exc: object) -> None:
    self.close()


@pytest.fixture(scope='module', params=['sync', 'async'])
def connect(request: pytest.FixtureRequest, vw_url: str) -> Iterator[Connect]:
  """Factory for logged-out clients: the sync client, or the async client behind :class:`AsyncAdapter`."""
  if request.param == 'sync':
    yield lambda **kwargs: VaultwardenClient(vw_url, **kwargs)
    return
  with anyio.from_thread.start_blocking_portal() as portal:
    yield lambda **kwargs: cast('VaultwardenClient', AsyncAdapter(portal, AsyncVaultwardenClient(vw_url, **kwargs)))


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
  # Unexpected data warnings fail the test (tests that feed broken data assert them with pytest.warns).
  # Set here rather than in pyproject: an ini filter would import vaultwarden2 before coverage starts.
  for item in items:
    item.add_marker(pytest.mark.filterwarnings('error::vaultwarden2.VaultwardenDataWarning'))


@pytest.fixture(scope='module', params=['sync', 'async'])
def admin_connect(request: pytest.FixtureRequest, vw_url: str) -> Iterator[Callable[[str | None], VaultwardenAdmin]]:
  """Factory for admin clients (sync, or async behind the adapter). Needs ``VW_ADMIN_TOKEN`` (the server's admin token)."""
  token = os.environ.get('VW_ADMIN_TOKEN')
  if not token:
    if os.environ.get('VW_REQUIRE_SERVER') == '1':
      pytest.fail('VW_ADMIN_TOKEN is not set')
    pytest.skip('VW_ADMIN_TOKEN not set (the admin token the test server was started with)')
  if request.param == 'sync':

    def sync_admin(override: str | None = None) -> VaultwardenAdmin:
      return VaultwardenAdmin(vw_url, override or token)

    yield sync_admin
    return
  with anyio.from_thread.start_blocking_portal() as portal:

    def async_admin(override: str | None = None) -> VaultwardenAdmin:
      return cast('VaultwardenAdmin', AsyncAdapter(portal, AsyncVaultwardenAdmin(vw_url, override or token)))

    yield async_admin
