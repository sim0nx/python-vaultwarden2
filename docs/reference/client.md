# User client

```python
from vaultwarden2 import AsyncVaultwardenClient, VaultwardenClient
```

`AsyncVaultwardenClient` is documented below. `VaultwardenClient` has the same constructor and methods,
called without `await`.

## Logging in

Both login methods also unlock the vault, so decrypted items are available right away.

### Email and master password

=== "Async"

    ```python
    async with AsyncVaultwardenClient('https://vault.example.org') as vw:
      await vw.login_password('me@example.org', master_password)
      items = await vw.search('github')
    ```

=== "Sync"

    ```python
    with VaultwardenClient('https://vault.example.org') as vw:
      vw.login_password('me@example.org', master_password)
      items = vw.search('github')
    ```

Accounts with two-step login raise `TwoFactorRequiredError`; call `login_password` again with
`two_factor_token=<code>`.

### Personal API key

The API key (`client_id` of the form `user.<uuid>` and `client_secret`) replaces email and password for
authentication; the master password is still needed to decrypt the vault. Read the key in the web vault or with
`get_api_key(master_password)`.

=== "Async"

    ```python
    async with AsyncVaultwardenClient('https://vault.example.org') as vw:
      await vw.login_api_key(client_id, client_secret, master_password)
      items = await vw.search('github')
    ```

=== "Sync"

    ```python
    with VaultwardenClient('https://vault.example.org') as vw:
      vw.login_api_key(client_id, client_secret, master_password)
      items = vw.search('github')
    ```

## Reference

::: vaultwarden2.AsyncVaultwardenClient

## Device

::: vaultwarden2.Device
    options:
      show_root_heading: true
