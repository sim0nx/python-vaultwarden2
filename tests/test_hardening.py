# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for the 2026-11-29 review: odd server answers and inputs must not lose data or hide items."""

from __future__ import annotations

import base64
import copy
import json
import time
from collections.abc import Callable
from dataclasses import replace
from typing import TYPE_CHECKING, Any

import httpx2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, x448

from vaultwarden2 import VaultwardenAdmin, VaultwardenClient, _core, _merge, crypto, dump, search, totp
from vaultwarden2._json import JsonObject
from vaultwarden2.crypto import SymmetricKey
from vaultwarden2.errors import ApiError, CryptoError, TotpError, TwoFactorRequiredError, UnsafeWriteError, VaultwardenDataWarning, VaultwardenError
from vaultwarden2.models import Attachment, Cipher, CipherType, Login, LoginUri, OrganizationUserType, SshKey, UriMatch

if TYPE_CHECKING:
  from pathlib import Path

KEYS = _core.UserKeys(user_key=SymmetricKey.generate())
URL = 'https://vault.example.org'


def enc(text: str, key: SymmetricKey | None = None) -> str:
  return str(crypto.encrypt(text, key or KEYS.user_key))


Handler = Callable[[httpx2.Request], httpx2.Response]


def client(handler: Handler) -> VaultwardenClient:
  """A logged-in sync client talking to an in-process fake server."""
  vw = VaultwardenClient(URL, http_client=httpx2.Client(base_url=URL, transport=httpx2.MockTransport(handler)))
  vw._access_token, vw._expires_at = 'token', 1e18  # noqa: SLF001 - fake session
  vw._keys = _core.UserKeys(user_key=KEYS.user_key)  # noqa: SLF001
  vw._profile = JsonObject({'id': 'u1', 'email': 'me@example.org', 'organizations': [{'id': 'org', 'name': 'Org'}]})  # noqa: SLF001
  return vw


def recorder(routes: dict[tuple[str, str], Any]) -> tuple[Handler, list[tuple[str, str, Any]]]:
  """A handler answering ``routes[(method, path)]`` with JSON and recording every request."""
  seen: list[tuple[str, str, Any]] = []

  def handle(request: httpx2.Request) -> httpx2.Response:
    body = json.loads(request.content) if request.content else None
    seen.append((request.method, request.url.raw_path.decode(), body))
    key = (request.method, request.url.path)
    if key not in routes:
      return httpx2.Response(404, json={'message': f'no route {key}'})
    return httpx2.Response(200, json=routes[key])

  return handle, seen


def sync_body(ciphers: list[dict[str, Any]]) -> dict[str, Any]:
  return {'object': 'sync', 'profile': {'id': 'u1', 'email': 'me@example.org', 'organizations': []}, 'folders': [], 'ciphers': ciphers, 'collections': []}


def note(cipher_id: str, **extra: Any) -> dict[str, Any]:
  return {'id': cipher_id, 'type': 2, 'name': enc(cipher_id), 'secureNote': {'type': 0}, **extra}


# ---------------------------------------------------------------- 1: type data hidden by the server


def ssh_item_hidden_by_server() -> dict[str, Any]:
  # vaultwarden answers sshKey: null when one of the three stored fields is empty
  return {
    'id': 'c1',
    'type': 5,
    'name': enc('deploy'),
    'revisionDate': '2026-11-28T10:00:00.000000Z',
    'fields': [],
    'passwordHistory': [],
    'login': None,
    'secureNote': None,
    'card': None,
    'identity': None,
    'sshKey': None,
  }


def test_hidden_type_data_is_reported() -> None:
  item = _core.decrypt_cipher(ssh_item_hidden_by_server(), KEYS)
  assert item.ssh_key is None
  assert any('sshKey' in issue for issue in item.issues)


@pytest.mark.parametrize('change', [{'ssh_key': SshKey(key_fingerprint='SHA256:abc')}, {'name': 'renamed'}])
def test_hidden_type_data_is_never_overwritten(change: dict[str, Any]) -> None:
  raw = ssh_item_hidden_by_server()
  item = _core.decrypt_cipher(copy.deepcopy(raw), KEYS)
  with pytest.raises(UnsafeWriteError, match='sshKey'):
    _merge.plan_update(replace(item, **change), raw, KEYS, 'u1')


# ---------------------------------------------------------------- 2: non-JSON success answers


def html_page(_request: httpx2.Request) -> httpx2.Response:
  return httpx2.Response(200, text='<html>Please sign in</html>', headers={'content-type': 'text/html'})


def test_non_json_success_is_an_error_not_an_empty_vault() -> None:
  vw = client(html_page)
  with pytest.raises(ApiError, match='non-JSON'):
    vw.sync()
  with pytest.raises(ApiError, match='non-JSON'):
    vw.ciphers()


def test_sync_without_item_list_is_an_error() -> None:
  handler, _ = recorder({('GET', '/api/sync'): {'object': 'error'}})
  with pytest.raises(ApiError, match='no item list'):
    client(handler).sync()


# ---------------------------------------------------------------- 3: one malformed item


@pytest.mark.parametrize('value', ['--1', '²', '٣', '9' * 5000, '1e3', ' 12 x'])
def test_odd_numeric_strings_are_issues_not_crashes(value: str) -> None:
  obj = JsonObject({'n': value})
  assert obj.get_int('n') is None
  assert obj.issues


def test_numeric_strings_still_accepted() -> None:
  assert JsonObject({'n': ' -42 '}).get_int('n') == -42


def test_one_malformed_item_does_not_break_sync() -> None:
  evil = note('evil', fields=[{'name': enc('f'), 'value': enc('v'), 'type': 0, 'linkedId': '9' * 5000}])
  handler, _ = recorder({('GET', '/api/sync'): sync_body([note('good'), evil])})
  with pytest.warns(VaultwardenDataWarning):
    vault = client(handler).sync()
  assert {c.id for c in vault.ciphers} == {'good', 'evil'}
  assert next(c for c in vault.ciphers if c.id == 'evil').issues


# ---------------------------------------------------------------- 4: organization updates


def test_update_group_sends_access_all_keyword() -> None:
  vw = client(recorder({})[0])
  assert vw._group_payload('org', 'g', [], [], None, access_all=True)['accessAll'] is True  # noqa: SLF001
  assert vw._group_payload('org', 'g', [], [], None, access_all=False)['accessAll'] is False  # noqa: SLF001


def test_update_member_keeps_direct_collections_hidden_by_the_member_list() -> None:
  # The member is in an access-all group, so the member list shows no collections; the direct assignment to c1
  # still exists and the server deletes it unless it is sent back.
  member = {'id': 'm1', 'userId': 'u2', 'email': 'bob@example.org', 'type': 2, 'status': 2, 'collections': [], 'permissions': None}
  handler, seen = recorder(
    {
      ('GET', '/api/accounts/profile'): {'id': 'u1', 'email': 'me@example.org', 'organizations': [{'id': 'org', 'name': 'Org'}]},
      ('GET', '/api/organizations/org/users'): {'data': [member]},
      ('GET', '/api/organizations/org/users/m1'): {**member, 'groups': ['g1']},
      ('GET', '/api/organizations/org/collections'): {'data': [{'id': 'c1'}, {'id': 'c2'}]},
      ('GET', '/api/organizations/org/collections/c1/users'): [{'id': 'm1', 'readOnly': True, 'hidePasswords': False, 'manage': False}],
      ('GET', '/api/organizations/org/collections/c2/users'): [{'id': 'other', 'readOnly': False, 'hidePasswords': False, 'manage': True}],
      ('PUT', '/api/organizations/org/users/m1'): None,
    }
  )
  client(handler).update_member('org', 'm1', role=OrganizationUserType.ADMIN)
  put = next(body for method, _path, body in seen if method == 'PUT')
  assert put['collections'] == [{'id': 'c1', 'readOnly': True, 'hidePasswords': False, 'manage': False}]
  assert put['groups'] == ['g1']


# ---------------------------------------------------------------- 5 and 6: backups


def test_dump_vault_refuses_an_incomplete_backup(tmp_path: Path) -> None:
  foreign = note('foreign')
  foreign['name'] = enc('not mine', SymmetricKey.generate())
  handler, _ = recorder({('GET', '/api/sync'): sync_body([note('good'), foreign])})
  vw = client(handler)
  path = tmp_path / 'vault.dump'
  with pytest.warns(VaultwardenDataWarning), pytest.raises(CryptoError, match='foreign'):
    vw.dump_vault(path, 'pass phrase', compressor=dump.NO_COMPRESSION, argon2=dump.Argon2Params(1, 8 * 1024, 1))
  assert not path.exists()
  with pytest.warns(VaultwardenDataWarning):
    vw.dump_vault(path, 'pass phrase', compressor=dump.NO_COMPRESSION, argon2=dump.Argon2Params(1, 8 * 1024, 1), allow_incomplete=True)
  assert [i['id'] for i in dump.load_dump(path, 'pass phrase')['items']] == ['good']


@pytest.mark.parametrize(
  'params', [dump.Argon2Params(time_cost=65), dump.Argon2Params(time_cost=0), dump.Argon2Params(lanes=300), dump.Argon2Params(memory_kib=4 * 1024 * 1024 + 1)]
)
def test_unreadable_argon2_settings_are_refused_before_writing(params: dump.Argon2Params) -> None:
  with pytest.raises(CryptoError, match='out of range'):
    dump.encrypt_dump(b'{}', 'pass phrase', compressor=dump.NO_COMPRESSION, argon2=params)


def test_highest_allowed_argon2_cost_round_trips() -> None:
  params = dump.Argon2Params(time_cost=dump.MAX_TIME_COST, memory_kib=8 * 255, lanes=dump.MAX_LANES)
  blob = dump.encrypt_dump(b'{}', 'pass phrase', compressor=dump.NO_COMPRESSION, argon2=params)
  assert dump.decrypt_dump(blob, 'pass phrase') == b'{}'


# ---------------------------------------------------------------- 7: ids in request paths


@pytest.mark.parametrize(('item_id', 'path'), [('../../accounts', '/api/ciphers/..%2F..%2Faccounts'), ('a?b#c', '/api/ciphers/a%3Fb%23c')])
def test_ids_cannot_change_the_endpoint(item_id: str, path: str) -> None:
  handler, seen = recorder({})
  with pytest.raises(ApiError):
    client(handler).delete(item_id)
  assert seen == [('DELETE', path, None)]


@pytest.mark.parametrize('item_id', ['', '.', '..'])
def test_dot_and_empty_ids_are_refused(item_id: str) -> None:
  handler, seen = recorder({})
  with pytest.raises(VaultwardenError, match='invalid id'):
    client(handler).delete(item_id)
  assert seen == []


def test_request_refuses_dot_segments() -> None:
  handler, seen = recorder({})
  with pytest.raises(VaultwardenError, match='segment'):
    client(handler).request('DELETE', '/api/ciphers/x/../../accounts')
  assert seen == []


def test_admin_email_with_slash_stays_one_segment() -> None:
  seen: list[str] = []

  def handle(request: httpx2.Request) -> httpx2.Response:
    seen.append(request.url.raw_path.decode())
    return httpx2.Response(200, json={'id': 'u9', 'email': 'a/b@example.org'})

  admin = VaultwardenAdmin(URL, 'token', http_client=httpx2.Client(base_url=URL, transport=httpx2.MockTransport(handle)))
  admin._logged_in = True  # noqa: SLF001 - fake session
  assert admin.get_user('a/b@example.org').id == 'u9'
  assert seen == ['/admin/users/by-mail/a%2Fb@example.org']


# ---------------------------------------------------------------- 8: bulk restore


def test_restore_many_refuses_read_only_items() -> None:
  deleted = '2026-11-28T10:00:00.000000Z'
  handler, seen = recorder({('GET', '/api/sync'): sync_body([note('mine', deletedDate=deleted), note('shared', deletedDate=deleted, edit=False)])})
  with pytest.raises(UnsafeWriteError, match='shared: read-only'):
    client(handler).restore_many(['mine', 'shared'])
  assert [method for method, _path, _body in seen] == ['GET']


# ---------------------------------------------------------------- 9: attachment upload failures


def attachment_server(delete_status: int) -> tuple[Handler, list[str]]:
  item = note('c1')
  seen: list[str] = []

  def handle(request: httpx2.Request) -> httpx2.Response:
    seen.append(f'{request.method} {request.url.path}')
    if request.method == 'GET' and request.url.path == '/api/ciphers/c1':
      return httpx2.Response(200, json=item)
    if request.url.path == '/api/ciphers/c1/attachment/v2':
      return httpx2.Response(200, json={'attachmentId': 'a1'})
    if request.method == 'POST' and request.url.path == '/api/ciphers/c1/attachment/a1':
      raise httpx2.ReadTimeout('upload timed out', request=request)
    return httpx2.Response(delete_status, json={})

  return handle, seen


@pytest.mark.parametrize('delete_status', [200, 500])
def test_failed_upload_removes_the_attachment_record(delete_status: int) -> None:
  handler, seen = attachment_server(delete_status)
  with pytest.raises(httpx2.ReadTimeout):  # the upload error is reported, also when the clean-up fails
    client(handler).add_attachment('c1', 'id.pdf', b'%PDF-1.7')
  assert seen[-1] == 'DELETE /api/ciphers/c1/attachment/a1'


# ---------------------------------------------------------------- 10, 11, 14: URI lookups


def login(uri: str, match: UriMatch | None = None) -> Cipher:
  return Cipher(type=CipherType.LOGIN, name=uri, id=uri, login=Login(username='u', uris=(LoginUri(uri=uri, match=match),)))


@pytest.mark.parametrize('mode', ['host', 'autofill'])
def test_backslash_url_is_matched_like_a_browser(mode: search.SearchMode) -> None:
  github = login('https://github.com', UriMatch.HOST)
  assert search.find_by_uri([github], 'https://evil.example\\@github.com/', mode=mode) == []
  assert search.find_by_uri([github], 'https://github.com\\login', mode=mode) == [github]


def test_slow_regex_rule_times_out_instead_of_hanging(caplog: pytest.LogCaptureFixture) -> None:
  hostile = login('(a|aa)+$', UriMatch.REGEX)
  url = 'https://example.org/' + 'a' * 60 + '!'
  started = time.monotonic()
  assert search.find_by_uri([hostile], url, mode='autofill') == []
  assert time.monotonic() - started < 5
  assert 'treated as no match' in caplog.text
  assert '(a|aa)' not in caplog.text  # vault data is never logged


def test_regex_rules_still_match() -> None:
  rule = login(r'^https://(www\.)?example\.org/login', UriMatch.REGEX)
  assert search.find_by_uri([rule], 'https://WWW.example.org/login?next=/', mode='autofill') == [rule]
  assert search.find_by_uri([login('(', UriMatch.REGEX)], 'https://example.org/', mode='autofill') == []


def test_ipv6_hosts_are_compared_whole() -> None:
  v6 = login('https://[2001:db8::1]:8443/')
  assert search.find_by_uri([v6], 'https://[2001:abcd::99]/', mode='autofill') == []
  assert search.find_by_uri([v6], 'https://[2001:db8::1]/', mode='autofill') == [v6]  # base domain ignores the port
  assert search.find_by_uri([v6], 'https://[2001:db8::1]:8443/x') == [v6]
  assert search.find_by_uri([v6], 'https://[2001:db8::1]/') == []  # host mode compares the port
  assert search.base_domain('[2001:db8::1]:8443') == '[2001:db8::1]'


# ---------------------------------------------------------------- 12: repr


def test_repr_leaves_out_notes_tokens_and_download_addresses() -> None:
  item = Cipher(
    type=CipherType.SECURE_NOTE,
    name='Bank',
    notes='PIN 4711',
    attachments=(Attachment(id='a1', file_name='f', size=1, url='https://vault.example.org/attachments/c1/a1?token=SECRET'),),
  )
  token = _core.TokenResponse(access_token='ACCESS', refresh_token='REFRESH', expires_in=1, data=JsonObject({}))
  text = repr(item) + repr(token)
  for secret in ('PIN 4711', 'SECRET', 'ACCESS', 'REFRESH'):
    assert secret not in text


# ---------------------------------------------------------------- 13: library errors for odd data


def test_totp_odd_times_and_periods() -> None:
  with pytest.raises(TotpError, match='1970'):
    totp.totp_code('JBSWY3DPEHPK3PXP', at=-100)
  huge = totp.totp_code('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=99999999999999999999', at=59)
  assert huge.code == totp.totp_code(totp.TotpSpec(secret=totp.parse_totp('JBSWY3DPEHPK3PXP').secret, period=10**20), at=59).code
  assert huge.valid_until.year == 9999


def test_two_factor_providers_ignore_non_ascii_digits() -> None:
  with pytest.raises(TwoFactorRequiredError) as info:
    _core.parse_token_response(400, {'TwoFactorProviders': ['0', '²']})
  assert info.value.providers == [0]


def test_key_types_ssh_cannot_use_raise_crypto_error() -> None:
  pem = x448.X448PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
  with pytest.raises(CryptoError, match='SSH'):
    crypto.ssh_public_key_and_fingerprint(pem.decode())


# ---------------------------------------------------------------- 15: member public keys


def public_key_b64(bits: int) -> str:
  key = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
  return base64.b64encode(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def test_short_rsa_keys_are_refused() -> None:
  with pytest.raises(CryptoError, match='1024 bits'):
    crypto.load_public_key(public_key_b64(1024))
  assert crypto.load_public_key(public_key_b64(2048)).key_size == 2048


def org_client(public_keys: list[dict[str, Any]]) -> tuple[VaultwardenClient, list[tuple[str, str, Any]]]:
  members: list[dict[str, Any]] = [{'id': m, 'userId': f'u-{m}', 'email': f'{m}@example.org', 'type': 2, 'status': 1, 'collections': []} for m in ('m1', 'm2')]
  handler, seen = recorder(
    {
      ('GET', '/api/accounts/profile'): {'id': 'u1', 'email': 'me@example.org', 'organizations': [{'id': 'org', 'name': 'Org'}]},
      ('GET', '/api/organizations/org/users'): {'data': members},
      ('POST', '/api/organizations/org/users/public-keys'): {'data': public_keys},
      ('POST', '/api/organizations/org/users/confirm'): {'data': []},
    }
  )
  vw = client(handler)
  vw._require_keys().org_keys['org'] = SymmetricKey.generate()  # noqa: SLF001 - confirmed membership
  return vw, seen


def test_confirm_members_encrypts_only_for_requested_members() -> None:
  key = public_key_b64(2048)
  vw, seen = org_client([{'id': 'm1', 'key': key}, {'id': 'intruder', 'key': key}])
  assert vw.confirm_members('org', ['m1']) == ['m1']
  confirm = next(body for method, path, body in seen if path.endswith('/confirm'))
  assert [k['id'] for k in confirm['keys']] == ['m1']


def test_confirm_members_refuses_when_a_key_is_missing() -> None:
  vw, seen = org_client([{'id': 'm1', 'key': public_key_b64(2048)}])
  with pytest.raises(UnsafeWriteError, match='m2'):
    vw.confirm_members('org', ['m1', 'm2'])
  assert not any(path.endswith('/confirm') for _method, path, _body in seen)
