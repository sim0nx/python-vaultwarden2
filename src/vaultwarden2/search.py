"""Finding items locally (the server cannot search encrypted data).

* `search`: case-insensitive substring search over name, username, URIs, notes and custom field names.
* `find_by_uri`: items for a URL. ``mode='host'`` (default) matches items with a URI on exactly the same
  host; ``mode='autofill'`` applies each item's own match setting like browser autofill does. The
  default "base domain" rule needs the Public Suffix List: ``pip install python-vaultwarden2[psl]``; without it
  base-domain matching falls back to host matching (with one logged warning).

Archived items and items in the trash are skipped unless ``include_archived`` / ``include_deleted`` is set.
"""

from __future__ import annotations

import functools
import ipaddress
import logging
import re
from typing import TYPE_CHECKING, Literal
from urllib.parse import urlsplit

from vaultwarden2.models import UriMatch

if TYPE_CHECKING:
  from collections.abc import Iterable

  from vaultwarden2.models import Cipher

log = logging.getLogger('vaultwarden2')

SearchMode = Literal['host', 'autofill']


def _visible(cipher: Cipher, include_archived: bool, include_deleted: bool) -> bool:
  """Whether an item passes the archived / trash filters.

  Args:
    cipher: The item.
    include_archived: Archived items pass.
    include_deleted: Items in the trash pass.

  Returns:
    True if the item should be considered.
  """
  return (include_archived or not cipher.is_archived) and (include_deleted or not cipher.is_deleted)


def search(ciphers: Iterable[Cipher], query: str, *, include_archived: bool = False, include_deleted: bool = False) -> list[Cipher]:
  """Find items whose name, username, URIs, notes or custom field names contain ``query``.

  Case-insensitive. Passwords, hidden field values and other secrets are never searched.

  Args:
    ciphers: The items to search, for example ``vault.ciphers``.
    query: The text to look for.
    include_archived: Also return archived items.
    include_deleted: Also return items in the trash.

  Returns:
    The matching items, in the given order.
  """
  needle = query.casefold()
  result = []
  for c in ciphers:
    if not _visible(c, include_archived, include_deleted):
      continue
    haystack = [c.name, c.notes, *(f.name for f in c.fields)]
    if c.login:
      haystack += [c.login.username, *(u.uri for u in c.login.uris)]
    if any(needle in text.casefold() for text in haystack if text):
      result.append(c)
  return result


def _parse(uri: str) -> tuple[str, str]:
  """Split a stored or looked-up URI into host and full URL. URIs without scheme are read as ``http://``.

  Args:
    uri: The URI.

  Returns:
    ``(host[:port] lowercased, full URL)``; the host is empty if it cannot be parsed.
  """
  url = uri if '://' in uri else f'http://{uri}'
  try:
    parts = urlsplit(url)
    host = (parts.hostname or '').lower()
    port = parts.port
  except ValueError:
    return '', url
  return (f'{host}:{port}' if port else host), url


@functools.cache
def _psl() -> object | None:
  """The Public Suffix List, loaded once (optional extra ``psl``).

  Returns:
    The list, or None if ``publicsuffixlist`` is not installed (logged once).
  """
  try:
    from publicsuffixlist import PublicSuffixList  # noqa: PLC0415 - optional extra

    return PublicSuffixList()
  except ImportError:
    log.warning("base-domain URI matching needs the 'psl' extra (pip install python-vaultwarden2[psl]); matching hosts exactly instead")
    return None


def base_domain(host: str) -> str:
  """The registrable domain of a host, as used by base-domain matching.

  Needs the ``psl`` extra for correct results with multi-part suffixes such as ``co.uk``; without it the host is
  returned unchanged.

  Args:
    host: The host name, optionally with port.

  Returns:
    The registrable domain (``login.example.co.uk`` -> ``example.co.uk``); the host itself for IP addresses,
    ``localhost`` and unknown suffixes.
  """
  name = host.rsplit(':', 1)[0] if host.count(':') == 1 else host
  try:
    ipaddress.ip_address(name.strip('[]'))
  except ValueError:
    psl = _psl()
    suffix = psl.privatesuffix(name) if psl is not None else None  # type: ignore[attr-defined]
    return suffix or name
  return name


def _matches(stored: str, match: UriMatch | int | None, target_host: str, target_url: str) -> bool:
  """Whether a stored URI matches a target according to its match rule.

  Args:
    stored: The stored URI.
    match: The stored match rule; None means base domain.
    target_host: The looked-up host (with port).
    target_url: The looked-up full URL.

  Returns:
    True on a match.
  """
  stored_host, stored_url = _parse(stored)
  rule = UriMatch.DOMAIN if match is None else match
  if rule == UriMatch.DOMAIN:
    return bool(stored_host) and base_domain(stored_host.split(':')[0]) == base_domain(target_host.split(':', maxsplit=1)[0])
  if rule == UriMatch.HOST:
    return bool(stored_host) and stored_host == target_host
  if rule == UriMatch.STARTS_WITH:
    return target_url.startswith(stored_url)
  if rule == UriMatch.EXACT:
    return target_url == stored_url
  return rule == UriMatch.REGEX and _regex_match(stored, target_url)  # NEVER and unknown rules: no match


def _regex_match(pattern: str, url: str) -> bool:
  """Match a stored regular expression; invalid expressions never match.

  Args:
    pattern: The regular expression.
    url: The URL to test.

  Returns:
    True on a match.
  """
  try:
    return re.search(pattern, url, re.IGNORECASE) is not None
  except re.error:
    return False


def find_by_uri(
  ciphers: Iterable[Cipher],
  url: str,
  *,
  mode: SearchMode = 'host',
  include_archived: bool = False,
  include_deleted: bool = False,
) -> list[Cipher]:
  """Find login items for a URL.

  Args:
    ciphers: The items to look through, for example ``vault.ciphers``.
    url: The address to look up; the scheme is optional.
    mode: ``'host'``: a stored URI has exactly the same host (and port). ``'autofill'``: each stored URI's own
      match rule (base domain by default, host, starts-with, exact, regular expression, never), as autofill does.
    include_archived: Also return archived items.
    include_deleted: Also return items in the trash.

  Returns:
    The matching login items, in the given order.
  """
  target_host, target_url = _parse(url)
  result = []
  for c in ciphers:
    if not c.login or not _visible(c, include_archived, include_deleted):
      continue
    for u in c.login.uris:
      if not u.uri:
        continue
      hit = _parse(u.uri)[0] == target_host if mode == 'host' else _matches(u.uri, u.match, target_host, target_url)
      if hit and target_host:
        result.append(c)
        break
  return result
