# Errors, logging and async

## Exceptions

All exceptions derive from `VaultwardenError`:

| Exception                | When |
|--------------------------|------|
| `AuthenticationError`    | wrong credentials, expired session |
| `TwoFactorRequiredError` | login needs a second factor (`.providers`) |
| `CryptoError`            | decryption failed, unsupported format, unsafe KDF settings |
| `TotpError`              | a TOTP seed is missing, malformed or unsupported |
| `NotUnlockedError`       | operation needs a logged-in client |
| `ApiError`               | unexpected HTTP status (`.status_code`, `.message`) |
| `RateLimitError`         | HTTP 429, retry later |
| `UnsafeWriteError`       | a write was refused to protect server data; nothing was sent |
| `ConflictError`          | the item changed on the server in a conflicting way; re-read and retry |
| `BulkOperationError`     | some entries of a bulk organization operation failed (`.failures`) |

## Logging and warnings

Problems with server data are reported in two ways:

- every single problem (an undecryptable item, a field of unexpected type, an unknown enum value) as
  `logging.warning` on the logger **`vaultwarden2`**; messages contain ids and field names, never values;
- one `VaultwardenDataWarning` per read that met problems, as a summary.

The library adds a `NullHandler`, so nothing is printed unless your application configures logging:

```python
import logging
logging.basicConfig(level=logging.WARNING)
```

Turn the summary into an error while developing: `python -W error::vaultwarden2.VaultwardenDataWarning`.
`InsecureTransportWarning` is issued for plain HTTP to non-local servers.

## Async

`AsyncVaultwardenClient` has exactly the same methods, as coroutines:

```python
import anyio
from vaultwarden2 import AsyncVaultwardenClient

async def main() -> None:
  async with AsyncVaultwardenClient('https://vault.example.org') as vw:
    await vw.login_password(email, password)
    for item in await vw.search('github'):
      print(item.name)

anyio.run(main)
```

It works with asyncio and trio (through anyio; trio checked with trio 0.35). CPU-heavy work (key derivation, bulk decryption, backups)
runs in worker threads so the event loop stays responsive, and concurrent requests share a single token
refresh. The sync client is generated from the async one, so both behave identically.

## Endpoints not wrapped yet

`request()` sends an authenticated call to any API path and returns the decoded JSON. It refreshes the access
token like every other method, but does no encryption or decryption: request bodies and responses are as the
server sends and expects them, with encrypted values left encrypted. A successful answer that is not JSON
(for example a proxy's login page) raises `ApiError`, and paths with `.` or `..` segments are refused.

```python
data = vw.request('GET', '/api/folders')
```
