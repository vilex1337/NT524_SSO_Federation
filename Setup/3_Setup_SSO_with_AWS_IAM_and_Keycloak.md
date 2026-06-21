# 3 · AWS ⇄ Keycloak — SAML 2.0 federation

AWS federates to Keycloak over **SAML 2.0**. Keycloak is registered in AWS IAM as a SAML
identity provider; on login Keycloak issues a SAML assertion containing one or more
**Role** attributes, and AWS lets the user assume the matching IAM role.

```
User → Keycloak (SAML client urn:amazon:webservices) → SAML assertion (Role + PrincipalTag)
     → https://signin.aws.amazon.com/saml → AWS Console as the asserted IAM role
```

## 1. Keycloak side — the SAML client

Created by `scripts/setup_keycloak_federation.py` (guide 1). Client
`urn:amazon:webservices` with these SAML attribute mappers:

| Mapper | SAML attribute | Source |
|---|---|---|
| Role | `https://aws.amazon.com/SAML/Attributes/Role` | group attribute `aws_roles` |
| RoleSessionName | `…/Attributes/RoleSessionName` | user email |
| SessionDuration | `…/Attributes/SessionDuration` | hardcoded (e.g. 10800) |
| PrincipalTag:Department | `…/Attributes/PrincipalTag:Department` | group attr `department` (ABAC) |
| TransitiveTagKeys | `…/Attributes/TransitiveTagKeys` | `Department` |

The **`aws_roles`** group attribute is the key: its value is
`arn:aws:iam::<acct>:role/<RoleName>,arn:aws:iam::<acct>:saml-provider/KeycloakSAML`.
Only groups that carry this attribute get any AWS access (e.g. `aws-admin`,
`aws-instance-ops`); `openstack-admin` deliberately has no `aws_roles` → no AWS access.

## 2. AWS side — register Keycloak as a SAML IdP

1. Download Keycloak's SAML descriptor:
   `https://keycloak.nt524project.uk/realms/multicloud/protocol/saml/descriptor`
2. IAM → Identity providers → **Add provider** → SAML → name `KeycloakSAML` → upload the
   descriptor. This yields the provider ARN
   `arn:aws:iam::<acct>:saml-provider/KeycloakSAML`.

## 3. AWS side — create the federated roles

`scripts/aws_developer_role.sh` and `scripts/aws_finegrained_roles.sh` create the roles.
Run in **AWS CloudShell** (or with admin credentials):

```bash
bash aws_finegrained_roles.sh     # KeycloakInstanceOperator + KeycloakNetworkOperator
# (aws_developer_role.sh creates KeycloakDeveloperRole; KeycloakFederatedAccess = admin)
```

Each role's **trust policy** allows the SAML provider to assume it:
```json
{ "Effect": "Allow",
  "Principal": { "Federated": "arn:aws:iam::<acct>:saml-provider/KeycloakSAML" },
  "Action": ["sts:AssumeRoleWithSAML", "sts:TagSession"],
  "Condition": { "StringEquals": { "SAML:aud": "https://signin.aws.amazon.com/saml" } } }
```

Roles (separation of duties on the provider side):
| IAM role | Permission policy |
|---|---|
| `KeycloakFederatedAccess` | full admin (existing) |
| `KeycloakInstanceOperator` | EC2 lifecycle; **Deny** `ModifyInstanceAttribute`, VPC/SG actions |
| `KeycloakNetworkOperator` | VPC/subnet/SG/routing; **Deny** `RunInstances`, IAM |
| `KeycloakDeveloperRole` | EC2 read + dev-tagged write, S3 read |

## 4. Wire the Keycloak group → role

In Keycloak, set the group's `aws_roles` attribute to the role ARN (done by the scripts):

| Keycloak group | assumes IAM role |
|---|---|
| `aws-admin` | `KeycloakFederatedAccess` |
| `aws-instance-ops` | `KeycloakInstanceOperator` |
| `aws-network-ops` | `KeycloakNetworkOperator` |

## 5. ABAC (optional, attribute-based)

The SAML assertion already carries `PrincipalTag:Department` (from the group's
`department` attribute) and marks it transitive. IAM policies can then gate actions with
`aws:PrincipalTag/Department` vs `aws:ResourceTag/Department` — one role, scoped by tag.

## 6. Verify

Browse to the Keycloak account console → Applications, or use the SAML SSO init URL, and
sign in as a user in `aws-admin`. You should land in the AWS Console as
`KeycloakFederatedAccess`. A user in `aws-instance-ops` can launch/stop EC2 but is denied
`ModifyInstanceAttribute` and all VPC actions.

> CloudTrail shows the federated identity and the `Department` principal tag on each
> action — ship it to ELK (`aws-cloudtrail-logs-*`, see `Setup/ELK/`).
