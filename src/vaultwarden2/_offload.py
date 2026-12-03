# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Concurrency helpers in async and sync variants.

The async client uses ``arun_cpu`` / ``new_async_lock``; unasyncd renames them to ``run_cpu`` /
``new_lock`` when it generates the sync client (see ``[tool.unasyncd]`` in pyproject.toml).
"""

from __future__ import annotations

import threading
from typing import TYPE_CHECKING, TypeVar, TypeVarTuple

import anyio
import anyio.to_thread

if TYPE_CHECKING:
  from collections.abc import Callable

R = TypeVar('R')
Ts = TypeVarTuple('Ts')


async def arun_cpu(func: Callable[[*Ts], R], *args: *Ts) -> R:
  """Run CPU-heavy work (key derivation, key generation, bulk decryption) in a worker thread.

  Keeps the event loop responsive.

  Args:
    func: The function to run.
    *args: Its positional arguments.

  Returns:
    The function's result.
  """
  return await anyio.to_thread.run_sync(func, *args)


def run_cpu(func: Callable[[*Ts], R], *args: *Ts) -> R:
  """Run CPU-heavy work directly (sync client: there is no event loop to protect).

  Args:
    func: The function to run.
    *args: Its positional arguments.

  Returns:
    The function's result.
  """
  return func(*args)


def new_async_lock() -> anyio.Lock:
  """A lock guarding token refresh in the async client.

  Returns:
    A new anyio lock.
  """
  return anyio.Lock()


def new_lock() -> threading.Lock:
  """A lock guarding token refresh in the sync client (which may be shared between threads).

  Returns:
    A new threading lock.
  """
  return threading.Lock()
