# API reference

| Page | Contents |
|------|----------|
| [User client](client.md) | `AsyncVaultwardenClient` / `VaultwardenClient`: login, vault, organizations, account, backups |
| [Admin client](admin.md) | `AsyncVaultwardenAdmin` / `VaultwardenAdmin`: server administration |
| [Models](models.md) | Items, folders, organizations, members and the enums used by both clients |
| [Errors](errors.md) | Exceptions and warnings |
| [Crypto and TOTP](crypto.md) | Client-side cryptography and one-time codes |
| [Search](search.md) | Local search and URI matching |
| [Export and backups](export.md) | JSON export and encrypted backup files |

The async and the sync clients have exactly the same methods: the sync ones are generated from the async source.
The reference documents the async clients; for the sync clients drop the `await`.
