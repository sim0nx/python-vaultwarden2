# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Python client library for Vaultwarden."""

import logging

from vaultwarden2._async.admin import AsyncVaultwardenAdmin
from vaultwarden2._async.client import AsyncVaultwardenClient
from vaultwarden2._core import Device
from vaultwarden2._sync.admin import VaultwardenAdmin
from vaultwarden2._sync.client import VaultwardenClient
from vaultwarden2.errors import (
  ApiError,
  AuthenticationError,
  BulkOperationError,
  ConflictError,
  CryptoError,
  InsecureTransportWarning,
  NotUnlockedError,
  RateLimitError,
  TotpError,
  TwoFactorRequiredError,
  UnsafeWriteError,
  VaultwardenDataWarning,
  VaultwardenError,
)

__all__ = [
  'ApiError',
  'AsyncVaultwardenAdmin',
  'AsyncVaultwardenClient',
  'AuthenticationError',
  'BulkOperationError',
  'ConflictError',
  'CryptoError',
  'Device',
  'InsecureTransportWarning',
  'NotUnlockedError',
  'RateLimitError',
  'TotpError',
  'TwoFactorRequiredError',
  'UnsafeWriteError',
  'VaultwardenAdmin',
  'VaultwardenClient',
  'VaultwardenDataWarning',
  'VaultwardenError',
]

logging.getLogger(__name__).addHandler(logging.NullHandler())
