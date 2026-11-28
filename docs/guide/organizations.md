# Organizations

Organizations, collections, members, groups and policies. Organization items are encrypted with an item key
wrapped with the organization key (older items directly with the organization key); every confirmed member
receives the organization key encrypted to their own public key.

## Organizations and collections

```python
org = vw.create_organization('Acme')                # with a "Default collection"
vw.rename_organization(org, 'Acme Inc')
ops = vw.create_collection(org, 'Ops')
vw.rename_collection(ops, 'Operations')             # member and group access is kept
vw.organization_collections(org)
vw.delete_collection(ops)                           # items stay in the organization
vw.leave_organization(org)
vw.delete_organization(org, master_password)        # deletes its items, collections, groups and policies
```

Collection names nest like folder names: `Ops/Servers` is shown inside `Ops` in the web vault and the apps.
The server knows no hierarchy, so renaming `Ops` does not rename `Ops/Servers`.

Organizations can be referenced by object, id or unique name.

## Organization items

```python
vw.create_login('DB', username='root', password='pw', organization=org, collections=[ops])
vw.organization_ciphers(org)                        # admin view of all items
vw.set_collections(item, [ops, archive])            # replaces the item's collections; at least one
vw.move_to_organization(personal_item, org, [ops])  # re-encrypted with the org key, attachments included
```

## Members

```python
from vaultwarden2.models import CollectionAccess, OrganizationUserType

vw.invite(org, ['bob@example.org'], collections=[CollectionAccess(id=ops.id, read_only=True)])
vw.confirm_member(org, 'bob@example.org')           # shares the org key with bob
vw.update_member(org, 'bob@example.org', role=OrganizationUserType.ADMIN)
vw.revoke_member(org, 'bob@example.org'); vw.restore_member(org, 'bob@example.org')
vw.remove_member(org, 'bob@example.org')
vw.members(org)
```

Members can be referenced by object, membership id or email. Bulk variants: `confirm_members`
(all accepted members by default), `revoke_members`, `restore_members`, `remove_members`; partial failures
raise `BulkOperationError` with the details.

Admins and owners always see every collection; the server ignores per-collection assignments for them.
vaultwarden has no real custom role: `OrganizationUserType.CUSTOM` is stored as `MANAGER` (only "manage all
collections" is kept), and managers are reported as `CUSTOM`.

!!! note "Trusting public keys"
    `confirm_member` encrypts the organization key to the member's public key *as provided by the server*.
    To protect against a malicious server, compare the key out of band and pin it:
    `vw.confirm_member(org, email, expected_public_key=key)` (see `vw.member_public_key(user_id)`).

## Groups

Needs `ORG_GROUPS_ENABLED=true` on the server.

```python
g = vw.create_group(org, 'Operators', collections=[ops], members=['alice@example.org'])
vw.update_group(org, g, members=['alice@example.org', 'bob@example.org'])
vw.group_members(org, g); vw.groups(org); vw.delete_group(org, g)
```

The server does not report whether a group has access to all collections, and every group update sets it:
`update_group` sends `access_all=False` unless you pass `access_all=True`. The web vault does the same:
its group requests carry no `accessAll`, which the server reads as false.

## Policies and the organization API key

```python
from vaultwarden2.models import PolicyType

vw.set_policy(org, PolicyType.PASSWORD_GENERATOR, data={'minLength': 20})
vw.policies(org)
client_id, secret = vw.organization_api_key(org, master_password)
```

Careful: policies take effect on existing members immediately; for example, enabling the two-step login policy
revokes every member without two-step login.
