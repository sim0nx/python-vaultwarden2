# SPDX-FileCopyrightText: 2026 Georges Toth
# SPDX-License-Identifier: Apache-2.0

"""Data models: decrypted vault items, folders, organizations, accounts and their enums.

All models are frozen dataclasses: change them with ``dataclasses.replace``. Enum-typed attributes hold the enum
member when the server value is known and the plain int otherwise, so new server-side values never break reading.
Secrets (passwords, notes, card numbers, private keys, TOTP seeds, hidden fields, attachment download addresses) are
left out of ``repr()``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import TYPE_CHECKING, Any, TypeAlias

from vaultwarden2.errors import TotpError
from vaultwarden2.totp import totp_code

if TYPE_CHECKING:
  from datetime import datetime

  from vaultwarden2.totp import TotpCode


class CipherType(IntEnum):
  """Type of a vault item.

  Attributes:
    LOGIN: Username, password, URIs, TOTP seed and passkeys (``Cipher.login``).
    SECURE_NOTE: Free text in ``Cipher.notes``.
    CARD: Payment card (``Cipher.card``).
    IDENTITY: Personal details (``Cipher.identity``).
    SSH_KEY: SSH key pair (``Cipher.ssh_key``).
    BANK_ACCOUNT: Bank account; its fields are in ``Cipher.data``.
    DRIVERS_LICENSE: Driver's license; its fields are in ``Cipher.data``.
    PASSPORT: Passport; its fields are in ``Cipher.data``.
  """

  LOGIN = 1
  SECURE_NOTE = 2
  CARD = 3
  IDENTITY = 4
  SSH_KEY = 5
  BANK_ACCOUNT = 6
  DRIVERS_LICENSE = 7
  PASSPORT = 8


class FieldType(IntEnum):
  """Type of a custom field.

  Attributes:
    TEXT: Plain text, shown openly.
    HIDDEN: Secret text, masked in the clients.
    BOOLEAN: A checkbox (``'true'`` / ``'false'``).
    LINKED: Linked to a built-in field of the item (see ``CustomField.linked_id``).
  """

  TEXT = 0
  HIDDEN = 1
  BOOLEAN = 2
  LINKED = 3


class UriMatch(IntEnum):
  """How a login URI is matched against a website (autofill rules of the official apps).

  Attributes:
    DOMAIN: Same base domain (``login.example.com`` matches ``example.com``). The default when unset.
    HOST: Same host name and port.
    STARTS_WITH: The website URL starts with the stored URI.
    EXACT: The website URL equals the stored URI.
    REGEX: The stored URI is a regular expression matched against the website URL.
    NEVER: Never matched (excluded from autofill).
  """

  DOMAIN = 0
  HOST = 1
  STARTS_WITH = 2
  EXACT = 3
  REGEX = 4
  NEVER = 5


class RepromptType(IntEnum):
  """Whether the official apps ask for the master password again before showing an item's secrets.

  Attributes:
    NONE: No re-prompt.
    PASSWORD: Ask for the master password.
  """

  NONE = 0
  PASSWORD = 1


class OrganizationUserType(IntEnum):
  """Role of a user in an organization.

  Attributes:
    OWNER: Full control, including billing, deleting the organization and managing owners.
    ADMIN: Manages members, collections, groups and policies; sees all collections.
    USER: Uses the collections assigned to them.
    MANAGER: Manages the collections assigned to them.
    CUSTOM: Custom permissions. vaultwarden stores this role as ``MANAGER`` (only "manage all collections" is
      kept, as access to all collections) and reports every manager as ``CUSTOM``.
  """

  OWNER = 0
  ADMIN = 1
  USER = 2
  MANAGER = 3
  CUSTOM = 4


class PolicyType(IntEnum):
  """Organization policies supported by vaultwarden.

  Attributes:
    TWO_FACTOR_AUTHENTICATION: Requires members to have two-step login enabled; vaultwarden revokes members
      without it.
    MASTER_PASSWORD: Sets minimum requirements for members' master passwords.
    PASSWORD_GENERATOR: Sets minimum requirements for the password generator.
    SINGLE_ORG: Restricts members to being part of a single organization.
    PERSONAL_OWNERSHIP: Forces newly added or cloned items to be owned by the organization rather than the
      member's personal vault.
    DISABLE_SEND: Members may not create Sends.
    SEND_OPTIONS: Sets options for Sends.
    RESET_PASSWORD: Allows administrators to recover member accounts.
    REMOVE_UNLOCK_WITH_PIN: Prevents members from unlocking the app with a PIN.
    RESTRICTED_ITEM_TYPES: Restricts the item types members can create.
    URI_MATCH_DEFAULTS: Sets the default URI match detection for autofill.
    AUTOTYPE_DEFAULT_SETTING: Sets the default behaviour of the autotype feature.
    ORGANIZATION_USER_NOTIFICATION: Displays an organization-configured banner message to members in their vault.
    FILL_ASSIST: Enables the Fill Assist autofill engine as default for members; vaultwarden requires the single
      organization policy first.
  """

  TWO_FACTOR_AUTHENTICATION = 0
  MASTER_PASSWORD = 1
  PASSWORD_GENERATOR = 2
  SINGLE_ORG = 3
  PERSONAL_OWNERSHIP = 5
  DISABLE_SEND = 6
  SEND_OPTIONS = 7
  RESET_PASSWORD = 8
  REMOVE_UNLOCK_WITH_PIN = 14
  RESTRICTED_ITEM_TYPES = 15
  URI_MATCH_DEFAULTS = 16
  AUTOTYPE_DEFAULT_SETTING = 17
  ORGANIZATION_USER_NOTIFICATION = 20
  FILL_ASSIST = 22


class TwoFactorProvider(IntEnum):
  """Two-step login methods.

  Attributes:
    AUTHENTICATOR: An authenticator app (TOTP).
    EMAIL: Codes sent by email.
    DUO: Duo Security.
    YUBIKEY: YubiKey OTP.
    U2F: Legacy U2F security keys.
    REMEMBER: A "remember me" token for a device that passed two-step login before.
    ORGANIZATION_DUO: Duo configured by an organization.
    WEBAUTHN: FIDO2 / WebAuthn security keys.
    RECOVERY_CODE: The recovery code; using it turns two-step login off.
  """

  AUTHENTICATOR = 0
  EMAIL = 1
  DUO = 2
  YUBIKEY = 3
  U2F = 4
  REMEMBER = 5
  ORGANIZATION_DUO = 6
  WEBAUTHN = 7
  RECOVERY_CODE = 8


class MemberStatus(IntEnum):
  """State of an organization membership.

  Attributes:
    REVOKED: Access revoked by an admin; the membership is kept and can be restored.
    INVITED: Invited, the user has not accepted yet.
    ACCEPTED: Accepted, waiting for an admin to confirm (and share the organization key).
    CONFIRMED: Full member with access to the organization key.
  """

  REVOKED = -1
  INVITED = 0
  ACCEPTED = 1
  CONFIRMED = 2


@dataclass(frozen=True, slots=True, kw_only=True)
class LoginUri:
  """A website or app a login belongs to.

  Attributes:
    uri: The address, for example ``https://github.com/login`` (decrypted).
    match: The match rule; None means the default (base domain).
  """

  uri: str | None
  match: UriMatch | int | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class Login:
  """The login part of an item.

  Attributes:
    username: The username.
    password: The password.
    totp: The TOTP seed (base32 secret, ``otpauth://totp/...`` or ``steam://...``). See ``has_totp`` and
      ``totp_code``.
    uris: The websites or apps the login belongs to.
    password_revision_date: When the password last changed.
    fido2_credentials: Passkeys, decrypted, with the keys as the server stores them (camelCase). Kept
      byte for byte on updates unless changed.
  """

  username: str | None = None
  password: str | None = field(default=None, repr=False)
  totp: str | None = field(default=None, repr=False)
  uris: tuple[LoginUri, ...] = ()
  password_revision_date: datetime | None = None
  fido2_credentials: tuple[dict[str, Any], ...] = field(default=(), repr=False, compare=False, hash=False)

  @property
  def has_totp(self) -> bool:
    """Whether a TOTP seed is stored.

    Returns:
      True if ``totp`` holds a non-empty seed.
    """
    return bool(self.totp and self.totp.strip())

  def totp_code(self, at: datetime | float | None = None) -> TotpCode:
    """The one-time code for the stored TOTP seed, computed locally.

    Args:
      at: The moment to compute the code for: a timezone-aware datetime or a Unix timestamp. Defaults to now.

    Returns:
      The code with its remaining validity; ``str(result)`` is the code itself.

    Raises:
      TotpError: No seed is stored, or the seed is malformed or unsupported (counter-based HOTP).

    Example:
      ```python
      if item.login.has_totp:
        code = item.login.totp_code()
        print(code.code, f'{code.remaining}s left')
      ```
    """
    if not self.totp or not self.totp.strip():
      raise TotpError('this login has no TOTP seed')
    return totp_code(self.totp, at)


@dataclass(frozen=True, slots=True, kw_only=True)
class Card:
  """The payment card part of an item. All values are strings, as the official apps store them.

  Attributes:
    cardholder_name: The name on the card.
    brand: The card brand, for example ``Visa``.
    number: The card number.
    exp_month: The expiry month, for example ``12``.
    exp_year: The expiry year, for example ``2030``.
    code: The security code (CVV).
  """

  cardholder_name: str | None = None
  brand: str | None = None
  number: str | None = field(default=None, repr=False)
  exp_month: str | None = None
  exp_year: str | None = None
  code: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class Identity:
  """The identity part of an item.

  Attributes:
    title: Title, for example ``Dr``.
    first_name: First name.
    middle_name: Middle name.
    last_name: Last name.
    address1: First address line.
    address2: Second address line.
    address3: Third address line.
    city: City.
    state: State or province.
    postal_code: Postal code.
    country: Country.
    company: Company.
    email: Email address.
    phone: Phone number.
    ssn: Social security number.
    username: Username.
    passport_number: Passport number.
    license_number: Driver's license number.
  """

  title: str | None = None
  first_name: str | None = None
  middle_name: str | None = None
  last_name: str | None = None
  address1: str | None = None
  address2: str | None = None
  address3: str | None = None
  city: str | None = None
  state: str | None = None
  postal_code: str | None = None
  country: str | None = None
  company: str | None = None
  email: str | None = None
  phone: str | None = None
  ssn: str | None = field(default=None, repr=False)
  username: str | None = None
  passport_number: str | None = field(default=None, repr=False)
  license_number: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class SshKey:
  """The SSH key part of an item.

  Attributes:
    private_key: The private key (OpenSSH or PEM format).
    public_key: The public key in OpenSSH format.
    key_fingerprint: The ``SHA256:...`` fingerprint.
  """

  private_key: str | None = field(default=None, repr=False)
  public_key: str | None = None
  key_fingerprint: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class CustomField:
  """A custom field of an item.

  Attributes:
    name: The field name.
    value: The value; for boolean fields ``'true'`` or ``'false'``.
    type: The field type.
    linked_id: For linked fields, the built-in field it refers to (its numeric id).
  """

  name: str | None
  value: str | None = field(repr=False)
  type: FieldType | int
  linked_id: int | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordHistoryEntry:
  """A previous password of a login.

  Attributes:
    password: The old password.
    last_used_date: When it was replaced.
  """

  password: str | None = field(repr=False)
  last_used_date: datetime | None


@dataclass(frozen=True, slots=True, kw_only=True)
class Attachment:
  """Attachment metadata. Download the content with ``download_attachment``.

  Attributes:
    id: The attachment id.
    file_name: The file name (decrypted).
    size: The size of the encrypted file in bytes (as reported by the uploading client).
    url: The download address the server reported.
    key: The attachment key, encrypted with the item key (internal).
  """

  id: str
  file_name: str | None
  size: int | None = None
  url: str | None = field(default=None, repr=False)  # carries a download token
  key: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class Cipher:
  """A vault item, decrypted.

  Exactly one of ``login``, ``card``, ``identity``, ``ssh_key`` is set for the matching type; secure notes use
  ``notes`` and ``secure_note_type``. Item types without a dedicated model (bank account, driver's license,
  passport, future types) keep their decrypted fields in ``data``.

  Attributes:
    type: The item type.
    name: The item name.
    id: The server id; empty for an item that has not been created yet.
    notes: Free-text notes.
    organization_id: The owning organization, or None for a personal item.
    folder_id: The folder (per user), or None.
    favorite: Marked as favorite (per user).
    reprompt: Whether the clients ask for the master password before showing secrets.
    login: Login data, for ``CipherType.LOGIN``.
    secure_note_type: The note type (always 0 today), for ``CipherType.SECURE_NOTE``.
    card: Card data, for ``CipherType.CARD``.
    identity: Identity data, for ``CipherType.IDENTITY``.
    ssh_key: SSH key data, for ``CipherType.SSH_KEY``.
    data: Decrypted type data for types without a dedicated model, by JSON key.
    fields: Custom fields.
    password_history: Previous passwords, newest first.
    attachments: Attachment metadata.
    collection_ids: Collections of an organization item.
    creation_date: When the item was created.
    revision_date: When the item last changed on the server.
    deleted_date: When the item was moved to the trash, or None.
    archived_date: When the item was archived, or None.
    edit: Whether the user may change the item (False for read-only collections).
    view_password: Whether the user may see the password (False with "hide passwords").
    issues: Parts of the server data that could not be interpreted, as ``path: problem``. Updates never touch
      them and refuse to change them.
    raw: The original JSON from the server. Used to keep fields this library does not know when the
      object is written back. Not part of equality or ``repr()``.
  """

  type: CipherType | int
  name: str | None
  id: str = ''
  notes: str | None = field(default=None, repr=False)  # secure notes keep their secrets here
  organization_id: str | None = None
  folder_id: str | None = None
  favorite: bool = False
  reprompt: RepromptType | int = RepromptType.NONE
  login: Login | None = None
  secure_note_type: int | None = None
  card: Card | None = None
  identity: Identity | None = None
  ssh_key: SshKey | None = None
  data: dict[str, Any] = field(default_factory=dict, repr=False, compare=False, hash=False)
  fields: tuple[CustomField, ...] = ()
  password_history: tuple[PasswordHistoryEntry, ...] = ()
  attachments: tuple[Attachment, ...] = ()
  collection_ids: tuple[str, ...] = ()
  creation_date: datetime | None = None
  revision_date: datetime | None = None
  deleted_date: datetime | None = None
  archived_date: datetime | None = None
  edit: bool = True
  view_password: bool = True
  issues: tuple[str, ...] = field(default=(), compare=False, hash=False)
  raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False, hash=False)

  @property
  def is_deleted(self) -> bool:
    """Whether the item is in the trash.

    Returns:
      True if ``deleted_date`` is set.
    """
    return self.deleted_date is not None

  @property
  def is_archived(self) -> bool:
    """Whether the item is archived.

    Returns:
      True if ``archived_date`` is set.
    """
    return self.archived_date is not None


@dataclass(frozen=True, slots=True, kw_only=True)
class Folder:
  """A folder of the personal vault.

  Attributes:
    name: The folder name (decrypted).
    id: The server id.
    revision_date: When the folder last changed.
    raw: The original JSON from the server. Used to keep fields this library does not know when the
      object is written back. Not part of equality or ``repr()``.
  """

  name: str | None
  id: str = ''
  revision_date: datetime | None = None
  raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False, hash=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class Organization:
  """An organization the user is a member of.

  Attributes:
    id: The organization id.
    name: The organization name.
    type: The user's role in it.
    status: The user's membership status.
    enabled: Whether the organization is enabled.
    raw: The original JSON from the server. Used to keep fields this library does not know when the
      object is written back. Not part of equality or ``repr()``.
  """

  id: str
  name: str | None
  type: OrganizationUserType | int | None = None
  status: int | None = None
  enabled: bool = True
  raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False, hash=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class Collection:
  """An organization collection, decrypted.

  Attributes:
    id: The collection id.
    organization_id: The organization it belongs to.
    name: The collection name.
    external_id: The identifier for directory synchronisation.
    read_only: The user may only read the items.
    hide_passwords: Passwords are hidden from the user.
    manage: The user may manage the collection.
    raw: The original JSON from the server. Used to keep fields this library does not know when the
      object is written back. Not part of equality or ``repr()``.
  """

  id: str
  organization_id: str
  name: str | None
  external_id: str | None = None
  read_only: bool = False
  hide_passwords: bool = False
  manage: bool = False
  raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False, hash=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class CollectionAccess:
  """A member's or group's access to one collection.

  Attributes:
    id: The collection id.
    read_only: Items can only be read.
    hide_passwords: Passwords are hidden.
    manage: The collection can be managed (renamed, access changed).
  """

  id: str
  read_only: bool = False
  hide_passwords: bool = False
  manage: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class Member:
  """A membership in an organization, as an admin sees it.

  Attributes:
    id: The membership id (not the user id).
    organization_id: The organization.
    user_id: The user's account id, or None while the invitation is not accepted.
    email: The member's email address.
    name: The member's display name.
    type: The member's role.
    status: The membership status.
    collections: The member's collection access (empty for admins and owners, who see everything).
    raw: The original JSON from the server. Used to keep fields this library does not know when the
      object is written back. Not part of equality or ``repr()``.
  """

  id: str
  organization_id: str
  user_id: str | None
  email: str | None
  name: str | None = None
  type: OrganizationUserType | int | None = None
  status: MemberStatus | int | None = None
  collections: tuple[CollectionAccess, ...] = ()
  raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False, hash=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class Group:
  """An organization group. Needs ``ORG_GROUPS_ENABLED=true`` on the server.

  Attributes:
    id: The group id.
    organization_id: The organization.
    name: The group name (plain text).
    external_id: The identifier for directory synchronisation.
    collections: The group's collection access.
    raw: The original JSON from the server. Used to keep fields this library does not know when the
      object is written back. Not part of equality or ``repr()``.
  """

  id: str
  organization_id: str
  name: str
  external_id: str | None = None
  collections: tuple[CollectionAccess, ...] = ()
  raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False, hash=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class Policy:
  """An organization policy.

  Attributes:
    type: The policy type.
    enabled: Whether the policy is active.
    data: Policy-specific options (camelCase keys as the server uses them), or None.
    raw: The original JSON from the server. Used to keep fields this library does not know when the
      object is written back. Not part of equality or ``repr()``.
  """

  type: PolicyType | int
  enabled: bool
  data: dict[str, Any] | None = None
  raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False, hash=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class OrganizationExport:
  """Decrypted content of an organization export.

  Attributes:
    organization_id: The organization.
    collections: All collections.
    ciphers: All items.
  """

  organization_id: str
  collections: tuple[Collection, ...] = ()
  ciphers: tuple[Cipher, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class TotpSetup:
  """A pending authenticator (TOTP) setup.

  Add ``uri`` (as QR code) or ``secret`` to an authenticator app, then finish the setup with a code from it.

  Attributes:
    secret: The base32 secret.
    uri: The ``otpauth://`` URI.
    verification_token: The server's token for finishing the setup (internal).
  """

  secret: str = field(repr=False)
  uri: str = field(repr=False)
  verification_token: str = field(repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class KnownDevice:
  """A device (client) that has logged in to the account.

  Attributes:
    id: The device record id.
    name: The device name the client reported.
    type: The device type number (21 is the SDK, used by this library).
    identifier: The client-chosen device identifier.
    creation_date: When the device first logged in.
    raw: The original JSON from the server. Used to keep fields this library does not know when the
      object is written back. Not part of equality or ``repr()``.
  """

  id: str
  name: str | None
  type: int | None
  identifier: str | None
  creation_date: datetime | None = None
  raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False, hash=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class Profile:
  """The logged-in account.

  Attributes:
    id: The user id.
    email: The email address.
    name: The display name.
    email_verified: Whether the email address is verified.
    premium: Whether the account has premium features (always true on vaultwarden).
    raw: The original JSON from the server. Used to keep fields this library does not know when the
      object is written back. Not part of equality or ``repr()``.
  """

  id: str
  email: str
  name: str | None = None
  email_verified: bool = False
  premium: bool = False
  raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False, hash=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class Vault:
  """Everything the user can see, decrypted (result of ``sync``).

  Attributes:
    profile: The account.
    folders: The folders.
    ciphers: The items (personal and organization).
    collections: The accessible collections.
    organizations: The memberships.
    undecryptable: Ids of items, folders, collections or organizations that could not be decrypted.
  """

  profile: Profile
  folders: tuple[Folder, ...] = ()
  ciphers: tuple[Cipher, ...] = ()
  collections: tuple[Collection, ...] = ()
  organizations: tuple[Organization, ...] = ()
  undecryptable: tuple[str, ...] = ()

  def get(self, item_id: str) -> Cipher | None:
    """Look up an item by id, without a request.

    Args:
      item_id: The item id.

    Returns:
      The item, or None if it is not in this vault.
    """
    return next((c for c in self.ciphers if c.id == item_id), None)


@dataclass(frozen=True, slots=True, kw_only=True)
class AdminMembership:
  """A user's membership in an organization, as the admin panel shows it.

  Attributes:
    organization_id: The organization.
    name: The organization name.
    type: The user's role.
    status: The membership status.
    enabled: Whether the organization is enabled.
  """

  organization_id: str
  name: str | None
  type: OrganizationUserType | int | None = None
  status: MemberStatus | int | None = None
  enabled: bool = True


@dataclass(frozen=True, slots=True, kw_only=True)
class AdminUser:
  """A user account as the server administrator sees it.

  Attributes:
    id: The user id.
    email: The email address.
    name: The display name.
    enabled: False if an administrator disabled the account.
    email_verified: Whether the email address is verified.
    two_factor_enabled: Whether two-step login is on.
    created_at: When the account was created.
    last_active: When the account was last used.
    organizations: The user's organization memberships.
    raw: The original JSON from the server. Used to keep fields this library does not know when the
      object is written back. Not part of equality or ``repr()``.
  """

  id: str
  email: str
  name: str | None = None
  enabled: bool = True
  email_verified: bool = False
  two_factor_enabled: bool = False
  created_at: datetime | None = None
  last_active: datetime | None = None
  organizations: tuple[AdminMembership, ...] = ()
  raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False, hash=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class AdminOrganization:
  """An organization as the server administrator sees it (collected from user memberships).

  Attributes:
    id: The organization id.
    name: The organization name.
    members: ``(user, role)`` pairs.
  """

  id: str
  name: str | None
  members: tuple[tuple[AdminUser, OrganizationUserType | int | None], ...] = ()

  @property
  def owners(self) -> tuple[AdminUser, ...]:
    """The members with the owner role.

    Returns:
      The owners.
    """
    return tuple(user for user, role in self.members if role == OrganizationUserType.OWNER)


ItemRef: TypeAlias = Cipher | str
"""A vault item or its id."""

FolderRef: TypeAlias = Folder | str
"""A folder, its id, or its (unique) name."""

OrganizationRef: TypeAlias = Organization | str
"""An organization, its id, or its (unique) name."""

CollectionRef: TypeAlias = Collection | CollectionAccess | str
"""A collection, a collection access entry, or a collection id."""

MemberRef: TypeAlias = Member | str
"""A membership, its id, or the member's email."""

GroupRef: TypeAlias = Group | str
"""A group, its id, or its (unique) name."""


AdminUserRef: TypeAlias = AdminUser | str
"""A user (admin view), their id, or their email."""

AdminOrganizationRef: TypeAlias = AdminOrganization | str
"""An organization (admin view), its id, or its (unique) name."""
