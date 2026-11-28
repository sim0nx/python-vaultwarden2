# Admin client

```python
from vaultwarden2 import AsyncVaultwardenAdmin, VaultwardenAdmin
```

`AsyncVaultwardenAdmin` is documented below. `VaultwardenAdmin` has the same constructor and methods, called
without `await`:

=== "Async"

    ```python
    async with AsyncVaultwardenAdmin('https://vault.example.org', admin_token) as admin:
      users = await admin.users()
    ```

=== "Sync"

    ```python
    with VaultwardenAdmin('https://vault.example.org', admin_token) as admin:
      users = admin.users()
    ```

::: vaultwarden2.AsyncVaultwardenAdmin
