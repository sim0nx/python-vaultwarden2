# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import pytest

from vaultwarden2 import AsyncVaultwardenClient, VaultwardenClient


def test_base_url_trailing_slash_stripped() -> None:
  with VaultwardenClient('https://vault.example.org/') as vw:
    assert vw.base_url == 'https://vault.example.org'


@pytest.mark.anyio
async def test_async_context_manager() -> None:
  async with AsyncVaultwardenClient('https://vault.example.org') as vw:
    assert vw.base_url == 'https://vault.example.org'


def test_sync_client_mirrors_async_api() -> None:
  public = {n for n in dir(AsyncVaultwardenClient) if not n.startswith('_')}
  assert public <= set(dir(VaultwardenClient))


@pytest.mark.integration
def test_alive_sync(vw_url: str) -> None:
  with VaultwardenClient(vw_url) as vw:
    assert vw.alive()


@pytest.mark.integration
@pytest.mark.anyio
async def test_alive_async(vw_url: str) -> None:
  async with AsyncVaultwardenClient(vw_url) as vw:
    assert await vw.alive()
