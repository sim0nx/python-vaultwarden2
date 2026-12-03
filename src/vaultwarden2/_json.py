# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Lenient JSON access for server responses.

Vaultwarden JSON mixes camelCase and PascalCase and changes over time. Everything here
is tolerant: keys are matched case-insensitively, missing keys become ``None``, unknown keys are
ignored. Callers keep the original object (``raw``) for round-tripping.

Tolerance must never hide data loss: when a key is *present* but holds a value of an unexpected
type, the getter still returns ``None`` but records an issue (``path: problem``). Objects created
from one root share its issue list, so a whole item's problems end up in one place. Writers refuse
to touch fields with recorded issues.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

_INT_TEXT = re.compile(r'-?[0-9]{1,18}')
"""Numeric strings accepted as integers: ASCII digits only, short enough never to fail ``int()``."""


class JsonObject:
  """Read-only, case-insensitive view of a JSON object that records type problems.

  Args:
    raw: The decoded JSON value. Anything that is not a dict behaves like an empty object (and is recorded as an
      issue unless it is None).
    path: Location of this object, used in issue messages (for example ``cipher 1234.login``).
    issues: The issue list to append to; objects created from one root share it. A new list by default.

  Attributes:
    raw: The wrapped dict (the original, with its original key spelling).
    path: Location of this object in issue messages.
    issues: Recorded problems as ``path: problem``; never contains values.
  """

  __slots__ = ('_data', 'issues', 'path', 'raw')

  raw: dict[str, Any]
  path: str
  issues: list[str]

  def __init__(self, raw: object, *, path: str = '', issues: list[str] | None = None) -> None:
    self.raw = raw if isinstance(raw, dict) else {}
    self._data = {str(k).lower(): v for k, v in self.raw.items()}
    self.path = path
    self.issues = issues if issues is not None else []
    if raw is not None and not isinstance(raw, dict):
      self.issue('', f'expected an object, got {type(raw).__name__}')

  def _where(self, key: str) -> str:
    """Location of a key for issue messages.

    Args:
      key: The key, or empty for the object itself.

    Returns:
      ``path.key``, or a placeholder for the root.
    """
    return f'{self.path}.{key}' if self.path and key else (self.path or key or '<root>')

  def issue(self, key: str, problem: str) -> None:
    """Record a problem with a key. No value is recorded: it may be secret.

    Args:
      key: The key the problem concerns (empty for the object itself).
      problem: What is wrong.
    """
    self.issues.append(f'{self._where(key)}: {problem}')

  def __contains__(self, key: str) -> bool:
    """Case-insensitive membership test.

    Args:
      key: The key.

    Returns:
      True if the key is present (in any spelling).
    """
    return key.lower() in self._data

  def get(self, key: str) -> Any:
    """The raw value of a key, without type checks.

    Args:
      key: The key (case-insensitive).

    Returns:
      The value, or None if absent.
    """
    return self._data.get(key.lower())

  def _typed(self, key: str, kind: type | tuple[type, ...], label: str) -> Any:
    """The value of a key if it has the expected type; records an issue otherwise.

    Args:
      key: The key.
      kind: The accepted type(s). ``bool`` is only accepted when listed explicitly.
      label: Description of the expected type for the issue message.

    Returns:
      The value, or None if absent or of another type.
    """
    v = self.get(key)
    if v is None:
      return None
    if isinstance(v, kind) and not (isinstance(v, bool) and bool not in (kind if isinstance(kind, tuple) else (kind,))):
      return v
    self.issue(key, f'expected {label}, got {type(v).__name__}')
    return None

  def get_str(self, key: str) -> str | None:
    """A string value.

    Args:
      key: The key.

    Returns:
      The string, or None if absent or not a string (recorded as issue).
    """
    v = self._typed(key, str, 'a string')
    return v if isinstance(v, str) else None

  def get_int(self, key: str) -> int | None:
    """An integer value; numeric strings (ASCII digits, at most 18) are accepted.

    Args:
      key: The key.

    Returns:
      The integer, or None if absent or not an integer (recorded as issue).
    """
    v = self.get(key)
    if isinstance(v, str) and _INT_TEXT.fullmatch(v.strip()):
      return int(v)
    v = self._typed(key, int, 'an integer')  # never a bool: _typed only accepts bool when asked to
    return v if isinstance(v, int) else None

  def get_bool(self, key: str, *, default: bool = False) -> bool:
    """A boolean value.

    Args:
      key: The key.
      default: The value when absent or not a boolean.

    Returns:
      The boolean.
    """
    v = self._typed(key, bool, 'a boolean')
    return v if isinstance(v, bool) else default

  def get_datetime(self, key: str) -> datetime | None:
    """An ISO-8601 timestamp.

    Args:
      key: The key.

    Returns:
      The datetime, or None if absent or unparseable (recorded as issue).
    """
    v = self.get_str(key)
    if v is None:
      return None
    try:
      return datetime.fromisoformat(v)
    except ValueError:
      self.issue(key, 'not an ISO-8601 timestamp')
      return None

  def obj(self, key: str) -> JsonObject | None:
    """A nested object, sharing this object's issue list.

    Args:
      key: The key.

    Returns:
      The nested object, or None if absent or not an object.
    """
    v = self._typed(key, dict, 'an object')
    return JsonObject(v, path=self._where(key), issues=self.issues) if v is not None else None

  def objs(self, key: str) -> list[JsonObject]:
    """A list of nested objects; non-object entries are recorded as issues and skipped.

    Args:
      key: The key.

    Returns:
      The nested objects; empty if absent.
    """
    v = self._typed(key, list, 'a list')
    if v is None:
      return []
    result = []
    for i, item in enumerate(v):
      if isinstance(item, dict):
        result.append(JsonObject(item, path=f'{self._where(key)}[{i}]', issues=self.issues))
      else:
        self.issue(f'{key}[{i}]', f'expected an object, got {type(item).__name__}')
    return result

  def strs(self, key: str) -> list[str]:
    """A list of strings; non-string entries are recorded as issues and skipped.

    Args:
      key: The key.

    Returns:
      The strings; empty if absent.
    """
    v = self._typed(key, list, 'a list')
    if v is None:
      return []
    result = []
    for i, item in enumerate(v):
      if isinstance(item, str):
        result.append(item)
      else:
        self.issue(f'{key}[{i}]', f'expected a string, got {type(item).__name__}')
    return result
