import boto3
from datetime import datetime, timezone

def audit_iam_keys(max_age_days=90):
    iam = boto3.client("iam")
    now = datetime.now(timezone.utc)
    print(f"=== IAM Access Key Audit (> {max_age_days} days old) ===")

    users = iam.list_users()["Users"]
    findings = 0
    for user in users:
        username = user["UserName"]
        keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
        for key in keys:
            age = (now - key["CreateDate"]).days
            if key["Status"] == "Active" and age > max_age_days:
                print(f"[FLAG] User: {username} | KeyId: {key['AccessKeyId']} | Age: {age} days")
                findings += 1
    if findings == 0:
        print("[OK] No stale active IAM access keys found.")

def audit_security_groups():
    ec2 = boto3.client("ec2")
    print("\n=== Open Security Group Audit (0.0.0.0/0 on SSH/RDP) ===")

    sgs = ec2.describe_security_groups()["SecurityGroups"]
    findings = 0
    for sg in sgs:
        for perm in sg.get("IpPermissions", []):
            from_port = perm.get("FromPort")
            to_port = perm.get("ToPort")
            if from_port in (22, 3389) or to_port in (22, 3389):
                for ip_range in perm.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        print(f"[FLAG] SG: {sg['GroupName']} ({sg['GroupId']}) allows 0.0.0.0/0 on port {from_port}")
                        findings += 1
    if findings == 0:
        print("[OK] No Security Groups expose SSH (22) or RDP (3389) to 0.0.0.0/0.")

if __name__ == "__main__":
    audit_iam_keys()
    audit_security_groups()
