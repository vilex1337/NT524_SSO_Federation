#!/bin/bash
# ============================================================================
#  AWS fine-grained authorization — NT524 capstone
#  Mirrors the OpenStack model: separation of duties via scoped IAM roles.
#
#  Creates two federated roles, parallel to the OpenStack operator roles:
#    KeycloakInstanceOperator  ≈ instance-operator  (EC2 lifecycle, no reconfig)
#    KeycloakNetworkOperator   ≈ network-operator   (VPC/SG/routing, no instances)
#
#  Leaves untouched:
#    KeycloakFederatedAccess  (admin — already working)
#    KeycloakDeveloperRole    (from aws_developer_role.sh, if created)
#
#  RUN THIS IN AWS CLOUDSHELL (or with admin AWS credentials):
#    bash aws_finegrained_roles.sh
#
#  After it runs, the Keycloak groups (aws-instance-ops / aws-network-ops) are
#  already wired on the Keycloak side to point at these role ARNs, so SAML
#  federation works immediately.
# ============================================================================
set -euo pipefail
ACCOUNT_ID="304359596438"
SAML_PROVIDER_ARN="arn:aws:iam::${ACCOUNT_ID}:saml-provider/KeycloakSAML"

# Shared trust policy — only the Keycloak SAML provider may assume these roles.
trust_policy() {
cat <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "${SAML_PROVIDER_ARN}" },
    "Action": ["sts:AssumeRoleWithSAML", "sts:TagSession"],
    "Condition": { "StringEquals": { "SAML:aud": "https://signin.aws.amazon.com/saml" } }
  }]
}
EOF
}

# ── Role 1: KeycloakInstanceOperator ────────────────────────────────────────
# EC2 instance lifecycle, but NOT ModifyInstanceAttribute (config change = admin).
# This is the AWS analogue of "create instance but not change config".
echo "[1] KeycloakInstanceOperator"
trust_policy > /tmp/trust_instance.json
aws iam create-role \
  --role-name KeycloakInstanceOperator \
  --assume-role-policy-document file:///tmp/trust_instance.json \
  --description "Federated EC2 instance operator — lifecycle only, no reconfiguration" \
  --max-session-duration 10800 2>/dev/null \
  && echo "  role created" || echo "  role exists — updating policy"

cat > /tmp/policy_instance.json <<'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadAll",
      "Effect": "Allow",
      "Action": ["ec2:Describe*", "ec2:Get*"],
      "Resource": "*"
    },
    {
      "Sid": "InstanceLifecycle",
      "Effect": "Allow",
      "Action": [
        "ec2:RunInstances",
        "ec2:StartInstances",
        "ec2:StopInstances",
        "ec2:RebootInstances",
        "ec2:TerminateInstances",
        "ec2:CreateTags"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyReconfigure",
      "Effect": "Deny",
      "Action": [
        "ec2:ModifyInstanceAttribute",
        "ec2:ModifyInstanceCreditSpecification",
        "ec2:ModifyInstancePlacement"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyNetworkAndIAM",
      "Effect": "Deny",
      "Action": ["ec2:*Vpc*", "ec2:*Subnet*", "ec2:*SecurityGroup*",
                 "ec2:*RouteTable*", "ec2:*InternetGateway*", "iam:*"],
      "Resource": "*"
    }
  ]
}
EOF
aws iam put-role-policy --role-name KeycloakInstanceOperator \
  --policy-name InstanceOperatorPolicy --policy-document file:///tmp/policy_instance.json
echo "  policy attached"

# ── Role 2: KeycloakNetworkOperator ──────────────────────────────────────────
# VPC / subnet / security-group / routing management, but CANNOT launch instances.
echo "[2] KeycloakNetworkOperator"
trust_policy > /tmp/trust_network.json
aws iam create-role \
  --role-name KeycloakNetworkOperator \
  --assume-role-policy-document file:///tmp/trust_network.json \
  --description "Federated network operator — VPC/SG/routing only, no instances" \
  --max-session-duration 10800 2>/dev/null \
  && echo "  role created" || echo "  role exists — updating policy"

cat > /tmp/policy_network.json <<'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadAll",
      "Effect": "Allow",
      "Action": ["ec2:Describe*", "ec2:Get*"],
      "Resource": "*"
    },
    {
      "Sid": "NetworkManagement",
      "Effect": "Allow",
      "Action": [
        "ec2:CreateVpc", "ec2:DeleteVpc", "ec2:ModifyVpcAttribute",
        "ec2:CreateSubnet", "ec2:DeleteSubnet", "ec2:ModifySubnetAttribute",
        "ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup",
        "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
        "ec2:RevokeSecurityGroupIngress", "ec2:RevokeSecurityGroupEgress",
        "ec2:CreateRouteTable", "ec2:DeleteRouteTable", "ec2:CreateRoute",
        "ec2:CreateInternetGateway", "ec2:AttachInternetGateway",
        "ec2:CreateTags"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyInstancesAndIAM",
      "Effect": "Deny",
      "Action": ["ec2:RunInstances", "ec2:TerminateInstances",
                 "ec2:StartInstances", "ec2:StopInstances", "iam:*"],
      "Resource": "*"
    }
  ]
}
EOF
aws iam put-role-policy --role-name KeycloakNetworkOperator \
  --policy-name NetworkOperatorPolicy --policy-document file:///tmp/policy_network.json
echo "  policy attached"

echo ""
echo "============================================================"
echo " DONE. Roles created:"
echo "   KeycloakInstanceOperator  arn:aws:iam::${ACCOUNT_ID}:role/KeycloakInstanceOperator"
echo "   KeycloakNetworkOperator   arn:aws:iam::${ACCOUNT_ID}:role/KeycloakNetworkOperator"
echo ""
echo " Keycloak groups aws-instance-ops / aws-network-ops are already wired"
echo " to these ARNs. Log in to the AWS Console via Keycloak SSO as:"
echo "   demo_aws_instance  → lands on KeycloakInstanceOperator"
echo "   demo_aws_network   → lands on KeycloakNetworkOperator"
echo "============================================================"
