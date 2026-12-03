# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Small helpers for differences between the supported Python versions."""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
  # Type checkers ship stubs for typing_extensions, so this needs no runtime dependency.
  from typing_extensions import override
elif sys.version_info >= (3, 12):
  from typing import override
else:  # Python 3.11: no typing.override; the decorator only matters to type checkers.
  from typing import TypeVar

  _F = TypeVar('_F')

  def override(method: _F) -> _F:
    """Return the method unchanged.

    Args:
      method: The overriding method.

    Returns:
      The same method.
    """
    return method


__all__ = ['override']
