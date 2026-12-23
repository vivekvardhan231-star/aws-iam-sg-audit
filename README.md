# AWS IAM & Security Group Audit Tool (Python / Boto3)

A lightweight Python script using AWS Boto3 to automate basic cloud security hygiene checks across IAM and EC2 Security Groups.

## What It Checks
- **Stale IAM Access Keys:** Flags active IAM access keys older than 90 days to support least-privilege and credential rotation policies.
- **Open Administrative Ports:** Identifies EC2 Security Groups exposing **SSH (port 22)** or **RDP (port 3389)** to the public internet (`0.0.0.0/0`).

## Prerequisites
- Python 3.8+
- `boto3` (`pip install boto3`)
- Configured AWS CLI credentials with read-only permissions (`iam:ListUsers`, `iam:ListAccessKeys`, `ec2:DescribeSecurityGroups`)

## How to Run
```bash
pip install boto3
python audit_aws.py
