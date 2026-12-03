# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Exceptions and warnings raised by vaultwarden2.

All exceptions derive from [VaultwardenError][vaultwarden2.VaultwardenError], so one ``except`` clause catches
everything the library raises on purpose.
"""


class VaultwardenError(Exception):
  """Base class of all exceptions raised by vaultwarden2."""


class AuthenticationError(VaultwardenError):
  """Login failed, or the session is no longer valid.

  Raised for wrong credentials, a rejected or expired session that cannot be renewed, a disabled account, or a
  wrong master password when unlocking.
  """


class TwoFactorRequiredError(AuthenticationError):
  """The account needs a second factor: log in again with a two-step login code.

  Args:
    providers: The two-step login methods the server offers (provider numbers).

  Attributes:
    providers: The offered methods, see [TwoFactorProvider][vaultwarden2.models.TwoFactorProvider]
      (for example 0 for an authenticator app, 1 for email).
  """

  providers: list[int]

  def __init__(self, providers: list[int]) -> None:
    super().__init__(f'two-factor authentication required (providers: {providers})')
    self.providers = providers


class CryptoError(VaultwardenError):
  """Decryption or key handling failed.

  Raised for wrong keys, tampered or malformed encrypted data, unsupported formats, and unsafe KDF settings
  announced by the server.
  """


class NotUnlockedError(VaultwardenError):
  """The operation needs a logged-in client with unlocked keys (or an organization key that is not available yet)."""


class ApiError(VaultwardenError):
  """The server answered with an unexpected HTTP status.

  Args:
    status_code: The HTTP status code.
    message: The error message from the server (or a summary of the response).

  Attributes:
    status_code: The HTTP status code.
    message: The error message from the server.
  """

  status_code: int
  message: str

  def __init__(self, status_code: int, message: str) -> None:
    super().__init__(f'HTTP {status_code}: {message}')
    self.status_code = status_code
    self.message = message


class RateLimitError(ApiError):
  """The server rejected the request because of rate limiting (HTTP 429). Wait and retry later."""


class BulkOperationError(VaultwardenError):
  """A bulk organization operation failed for some entries; the others were applied.

  Args:
    failures: The error message for each failed entry, by membership id.

  Attributes:
    failures: The error message for each failed entry, by membership id.
  """

  failures: dict[str, str]

  def __init__(self, failures: dict[str, str]) -> None:
    super().__init__(f'{len(failures)} entries failed: ' + '; '.join(f'{k}: {v}' for k, v in failures.items()))
    self.failures = failures


class InsecureTransportWarning(UserWarning):
  """The server is reached over plain HTTP, so login hashes, tokens and encrypted data travel unprotected.

  Not raised for ``localhost``, ``127.0.0.1``, ``::1`` and ``*.localhost``.
  """


class UnsafeWriteError(VaultwardenError):
  """A write was refused because it could lose or corrupt data on the server. Nothing was sent.

  Raised, for example, when an update would overwrite data the library cannot interpret, when a payload fails
  verification, or when the server left out data an update would have to send back.
  """


class ConflictError(UnsafeWriteError):
  """The item changed on the server since it was read, in a way that conflicts with the update. Nothing was sent.

  Read the item again, re-apply the change and retry.
  """


class VaultwardenDataWarning(UserWarning):
  """Server data could not be fully decrypted or interpreted.

  Issued once per read that met problems. Each problem is logged in detail on the ``vaultwarden2`` logger;
  affected items are listed in ``Vault.undecryptable`` or carry ``Cipher.issues``.
  """


class TotpError(VaultwardenError):
  """A TOTP seed is missing, malformed or of an unsupported kind. The secret is never part of the message."""
