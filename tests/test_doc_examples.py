# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""The examples in the client's docstring must run as written (against a real vaultwarden)."""

from __future__ import annotations

import ast
import inspect
import re
import textwrap
import uuid
from typing import TYPE_CHECKING

import pytest

from vaultwarden2 import VaultwardenClient
from vaultwarden2.crypto import KdfParams

if TYPE_CHECKING:
  from conftest import Connect

pytestmark = pytest.mark.integration


def _examples() -> list[str]:
  doc = inspect.getdoc(VaultwardenClient) or ''
  return [textwrap.dedent(code) for code in re.findall(r'```python\n(.*?)```', doc, re.DOTALL)]


def test_docstring_has_password_and_api_key_examples() -> None:
  examples = _examples()
  assert len(examples) == 2
  assert 'login_password' in examples[0]
  assert 'login_api_key' in examples[1]
  for code in examples:
    ast.parse(code)  # sync form, generated from the async source
    assert 'await' not in code


@pytest.mark.parametrize('index', [0, 1], ids=['password', 'api-key'])
def test_docstring_example_runs(connect: Connect, vw_url: str, monkeypatch: pytest.MonkeyPatch, index: int) -> None:
  email = f'docs-{uuid.uuid4().hex[:8]}@example.org'
  password = 'docs example password'
  with connect() as vw:
    vw.register(email, password, kdf=KdfParams.pbkdf2(100_000))
    vw.login_password(email, password)
    client_id, client_secret = vw.get_api_key(password)
  monkeypatch.setenv('VW_PASSWORD', password)
  monkeypatch.setenv('VW_CLIENT_ID', client_id)
  monkeypatch.setenv('VW_CLIENT_SECRET', client_secret)
  code = _examples()[index].replace("'https://vault.example.org'", repr(vw_url)).replace("'me@example.org'", repr(email))
  exec(compile(code, f'VaultwardenClient docstring example {index}', 'exec'), {'input': lambda _prompt: '000000'})  # noqa: S102
