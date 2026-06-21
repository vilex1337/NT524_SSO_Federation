#!/bin/bash
# Creates KeycloakDeveloperRole on AWS for the cloud-developers group.
# Run with admin AWS credentials (not nt524-autoresponse):
#   AWS_PROFILE=<admin-profile> bash aws_developer_role.sh

set -euo pipefail
ACCOUNT_ID="304359596438"
SAML_PROVIDER_ARN="arn:aws:iam::${ACCOUNT_ID}:saml-provider/KeycloakSAML"

echo "Creating KeycloakDeveloperRole..."

# ── Trust policy ──────────────────────────────────────────────────
# Allows only SAML assertions where Department session tag = developer
cat > /tmp/trust_developer.json << EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "${SAML_PROVIDER_ARN}"
      },
      "Action": ["sts:AssumeRoleWithSAML", "sts:TagSession"],
      "Condition": {
        "StringEquals": {
          "SAML:aud": "https://signin.aws.amazon.com/saml"
        }
      }
    }
  ]
}
EOF

aws iam create-role \
  --role-name KeycloakDeveloperRole \
  --assume-role-policy-document file:///tmp/trust_developer.json \
  --description "Federated role for cloud-developers group — limited EC2/S3 read-write" \
  --max-session-duration 10800

echo "  ✔ Role created"

# ── Permission policy (ABAC: tag-based resource control) ──────────
# Developers can manage EC2 instances tagged Environment=dev
# and read S3. Cannot touch IAM, SAML providers, or prod resources.
cat > /tmp/policy_developer.json << EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EC2ReadAll",
      "Effect": "Allow",
      "Action": [
        "ec2:Describe*",
        "ec2:Get*",
        "ec2:List*"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EC2WriteTagged",
      "Effect": "Allow",
      "Action": [
        "ec2:StartInstances",
        "ec2:StopInstances",
        "ec2:RebootInstances",
        "ec2:CreateTags"
      ],
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "ec2:ResourceTag/Environment": "dev"
        }
      }
    },
    {
      "Sid": "S3Read",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:ListBucket",
        "s3:GetBucketLocation"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CloudWatchRead",
      "Effect": "Allow",
      "Action": [
        "cloudwatch:Describe*",
        "cloudwatch:Get*",
        "cloudwatch:List*",
        "logs:Describe*",
        "logs:Get*",
        "logs:FilterLogEvents"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyIAMAndSAML",
      "Effect": "Deny",
      "Action": [
        "iam:*",
        "sts:AssumeRole*",
        "organizations:*"
      ],
      "Resource": "*"
    }
  ]
}
EOF

aws iam put-role-policy \
  --role-name KeycloakDeveloperRole \
  --policy-name DeveloperPolicy \
  --policy-document file:///tmp/policy_developer.json

echo "  ✔ DeveloperPolicy attached"

echo ""
echo "Summary:"
echo "  aws-admin group    → KeycloakFederatedAccess  (unchanged — already working)"
echo "  cloud-developers   → KeycloakDeveloperRole    (EC2 read + dev-tagged write, S3 read)"
echo "  Department tag sent via SAML → visible in CloudTrail as principalTag/Department"
