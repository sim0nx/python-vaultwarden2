# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Async event-loop responsiveness and single token refresh, against an in-process fake server (httpx2.MockTransport)."""

from __future__ import annotations

import io
import json
import threading
import time
from typing import Any
from urllib.parse import parse_qs

import anyio
import httpx2
import pytest

from vaultwarden2 import AsyncVaultwardenClient, AuthenticationError, VaultwardenClient, crypto
from vaultwarden2.crypto import KdfParams, SymmetricKey

EMAIL = 'fake@example.org'
PASSWORD = 'pw'
SLOW_KDF = KdfParams.pbkdf2(600_000)  # the default of vaultwarden and the official apps; ~0.1-0.5 s of CPU


class FakeServer:
  """Just enough of vaultwarden for login, refresh and one authenticated GET."""

  def __init__(self, kdf: KdfParams) -> None:
    self.kdf = kdf
    master_key = crypto.make_master_key(PASSWORD, EMAIL, kdf)
    self.protected_key = str(crypto.encrypt(SymmetricKey.generate().to_bytes(), SymmetricKey.stretch(master_key)))
    self.refreshes = 0
    self.token_counter = 0
    self.lock = threading.Lock()
    self.revoked: set[str] = set()
    self.reject_all = False
    self.api_calls = 0

  def _token(self, expires_in: int = 3600) -> dict[str, Any]:
    with self.lock:
      self.token_counter += 1
      return {'access_token': f'token-{self.token_counter}', 'refresh_token': f'refresh-{self.token_counter}', 'expires_in': expires_in}

  async def handle_async(self, request: httpx2.Request) -> httpx2.Response:
    """Async handler that yields to the event loop during a refresh, so concurrent tasks really overlap."""
    if parse_qs(request.content.decode()).get('grant_type') == ['refresh_token']:
      await anyio.sleep(0.05)
    return self.handle(request, delay=False)

  def handle(self, request: httpx2.Request, *, delay: bool = True) -> httpx2.Response:
    path = request.url.path
    if path == '/identity/accounts/prelogin':
      return httpx2.Response(200, json={'kdf': int(self.kdf.type), 'kdfIterations': self.kdf.iterations})
    if path == '/identity/connect/token':
      form = parse_qs(request.content.decode())
      if form['grant_type'] == ['refresh_token']:
        with self.lock:
          self.refreshes += 1
        if delay:
          time.sleep(0.05)  # widen the race window for threads
        return httpx2.Response(200, json=self._token())
      return httpx2.Response(200, json={**self._token(), 'Key': self.protected_key})
    auth = request.headers.get('Authorization', '')
    if path.startswith('/api/anything'):
      with self.lock:
        self.api_calls += 1
    if not auth.startswith('Bearer token-') or self.reject_all or auth.removeprefix('Bearer ') in self.revoked:
      return httpx2.Response(401, json={'message': 'unauthorized'})
    if path == '/api/accounts/profile':
      return httpx2.Response(200, json={'id': 'u1', 'email': EMAIL, 'organizations': []})
    return httpx2.Response(200, content=json.dumps({'ok': True}).encode(), headers={'content-type': 'application/json'})


@pytest.fixture
def anyio_backend() -> str:
  return 'asyncio'


@pytest.mark.anyio
async def test_kdf_does_not_block_event_loop() -> None:
  server = FakeServer(SLOW_KDF)
  ticks = 0
  done = anyio.Event()

  async def ticker() -> None:
    nonlocal ticks
    while not done.is_set():
      ticks += 1
      await anyio.sleep(0.005)

  http = httpx2.AsyncClient(base_url='http://vw.localhost', transport=httpx2.MockTransport(server.handle))
  elapsed = 0.0
  async with AsyncVaultwardenClient('http://vw.localhost', http_client=http) as vw, anyio.create_task_group() as tg:
    tg.start_soon(ticker)
    started = time.monotonic()
    await vw.login_password(EMAIL, PASSWORD)
    elapsed = time.monotonic() - started
    done.set()
  assert vw.is_unlocked
  # With the KDF on the loop thread the ticker would be starved for the whole derivation.
  assert ticks >= max(3, int(elapsed / 0.005 * 0.3)), (ticks, elapsed)


@pytest.mark.anyio
async def test_concurrent_async_requests_refresh_once() -> None:
  server = FakeServer(KdfParams.pbkdf2(100_000))
  http = httpx2.AsyncClient(base_url='http://vw.localhost', transport=httpx2.MockTransport(server.handle_async))
  async with AsyncVaultwardenClient('http://vw.localhost', http_client=http) as vw:
    await vw.login_password(EMAIL, PASSWORD)
    vw._expires_at = 0.0  # noqa: SLF001 - force expiry
    results: list[Any] = []

    async def call() -> None:
      results.append(await vw.request('GET', '/api/anything'))

    async with anyio.create_task_group() as tg:
      for _ in range(10):
        tg.start_soon(call)
  assert results == [{'ok': True}] * 10
  assert server.refreshes == 1


def test_concurrent_sync_requests_refresh_once() -> None:
  server = FakeServer(KdfParams.pbkdf2(100_000))
  http = httpx2.Client(base_url='http://vw.localhost', transport=httpx2.MockTransport(server.handle))
  with VaultwardenClient('http://vw.localhost', http_client=http) as vw:
    vw.login_password(EMAIL, PASSWORD)
    vw._expires_at = 0.0  # noqa: SLF001 - force expiry
    results: list[Any] = []
    threads = [threading.Thread(target=lambda: results.append(vw.request('GET', '/api/anything'))) for _ in range(10)]
    for t in threads:
      t.start()
    for t in threads:
      t.join()
  assert results == [{'ok': True}] * 10
  assert server.refreshes == 1


def test_explicit_refresh_still_works() -> None:
  server = FakeServer(KdfParams.pbkdf2(100_000))
  http = httpx2.Client(base_url='http://vw.localhost', transport=httpx2.MockTransport(server.handle))
  with VaultwardenClient('http://vw.localhost', http_client=http) as vw:
    vw.login_password(EMAIL, PASSWORD)
    vw.refresh()
    vw.refresh()
  assert server.refreshes == 2


def _logged_in(server: FakeServer) -> VaultwardenClient:
  http = httpx2.Client(base_url='http://vw.localhost', transport=httpx2.MockTransport(server.handle))
  vw = VaultwardenClient('http://vw.localhost', http_client=http)
  vw.login_password(EMAIL, PASSWORD)
  return vw


def test_revoked_token_refreshed_and_request_retried_once() -> None:
  server = FakeServer(KdfParams.pbkdf2(100_000))
  with _logged_in(server) as vw:
    server.revoked.add(vw._access_token or '')  # noqa: SLF001 - server-side revocation
    assert vw.request('GET', '/api/anything') == {'ok': True}
  assert server.refreshes == 1
  assert server.api_calls == 2


def test_persistent_401_raises_after_single_retry() -> None:
  server = FakeServer(KdfParams.pbkdf2(100_000))
  with _logged_in(server) as vw:
    server.reject_all = True
    with pytest.raises(AuthenticationError):
      vw.request('GET', '/api/anything')
  assert server.refreshes == 1
  assert server.api_calls == 2


def test_stream_upload_not_retried() -> None:
  server = FakeServer(KdfParams.pbkdf2(100_000))
  with _logged_in(server) as vw:
    server.revoked.add(vw._access_token or '')  # noqa: SLF001
    with pytest.raises(AuthenticationError):
      vw.request('POST', '/api/anything', files={'data': ('f', io.BytesIO(b'x'), 'application/octet-stream')})
    assert server.refreshes == 0
    assert vw.request('POST', '/api/anything', files={'data': ('f', b'x', 'application/octet-stream')}) == {'ok': True}
  assert server.refreshes == 1
