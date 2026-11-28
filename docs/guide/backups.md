# Exports and backups

## JSON export

```python
from vaultwarden2.export import to_export_json

personal = to_export_json(vw.sync(include_archived=True))   # folders + personal items
acme = to_export_json(vw.export_organization(org))          # collections + organization items
```

The result has the structure and field names of the unencrypted JSON export of the web vault (the "Bitwarden
JSON" format), so the web vault and the official apps can import it. It contains every secret in plain text; attachments are not part of
the format.

## Encrypted backup files

```python
vw.dump_vault('vault.vwdump', passphrase)                   # personal vault, archived items included
vw.dump_organization(org, 'acme.vwdump', passphrase)

from vaultwarden2.dump import load_dump
data = load_dump('acme.vwdump', passphrase)                 # back to the JSON export structure
```

- Encryption: the passphrase is stretched with Argon2id (RFC 9106 defaults, fresh salt per file) into a
  key for ChaCha20-Poly1305. The whole file header is authenticated; any modification is detected.
- Compression: zstd by default (Python 3.14+, or the `zstd` extra), otherwise lzma. Any module with
  `compress()`/`decompress()` works: `vw.dump_vault(path, passphrase, compressor=gzip)`.
- Files are created with mode `0600` and never overwrite an existing file.
- The passphrase is the only protection: use a long one.
- `dump_vault` writes nothing if anything in the vault cannot be decrypted, since the backup would be
  incomplete; pass `allow_incomplete=True` to write it anyway. `dump_organization` fails the same way.
- Custom `Argon2Params` must stay within the range the file can be read back with (time cost 1-64, lanes
  1-255, memory from 8 KiB per lane up to 4 GiB); others are refused before anything is written.

Lower-level functions for bytes instead of files: `vaultwarden2.dump.encrypt_dump` / `decrypt_dump`.
