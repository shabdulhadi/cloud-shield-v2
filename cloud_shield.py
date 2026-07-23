import boto3
import json
from botocore.exceptions import ClientError

print("=" * 60)
print("🛡️   C L O U D - S H I E L D :  U N I F I E D  S C A N N E R   🛡️")
print("=" * 60)
print("Starting full account security audit...\n")

# Connect to AWS Services
s3_client = boto3.client('s3')
ec2_client = boto3.client('ec2', region_name='us-east-1')

# This dictionary will store our final report data
scan_results = {
    "summary": {
        "total_checks": 0,
        "failed_checks": 0,
        "passed_checks": 0,
        "security_score": 100
    },
    "vulnerabilities": []
}

def add_vulnerability(service, resource_id, severity, title, remediation):
    """Helper function to add found issues to our report list"""
    scan_results["vulnerabilities"].append({
        "service": service,
        "resource_id": resource_id,
        "severity": severity,
        "title": title,
        "remediation": remediation
    })
    scan_results["summary"]["failed_checks"] += 1

# ==========================================================
# 1. AUDITING S3 BUCKETS
# ==========================================================
print("📁 Checking S3 Buckets...")
try:
    s3_response = s3_client.list_buckets()
    buckets = s3_response.get('Buckets', [])
    
    for bucket in buckets:
        bucket_name = bucket['Name']
        scan_results["summary"]["total_checks"] += 1
        
        try:
            public_config = s3_client.get_public_access_block(Bucket=bucket_name)
            config = public_config['PublicAccessBlockConfiguration']
            
            if config['BlockPublicAcls'] and config['BlockPublicPolicy']:
                print(f"   🟢 {bucket_name}: Safe")
                scan_results["summary"]["passed_checks"] += 1
            else:
                print(f"   🚨 {bucket_name}: ALERT! Public access block is partially disabled.")
                add_vulnerability(
                    service="S3",
                    resource_id=bucket_name,
                    severity="HIGH",
                    title="Public Access Block is Disabled",
                    remediation="Enable 'Block all public access' in S3 Console bucket properties."
                )
        except ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchPublicAccessBlockConfiguration':
                print(f"   🚨 {bucket_name}: ALERT! No public access configuration found.")
                add_vulnerability(
                    service="S3",
                    resource_id=bucket_name,
                    severity="HIGH",
                    title="No Public Access Configuration Found",
                    remediation="Configure 'Block all public access' to explicitly block public access."
                )
except Exception as e:
    print(f"   ❌ S3 Error: {str(e)}")

print()

# ==========================================================
# 2. AUDITING FIREWALL PORTS (SECURITY GROUPS)
# ==========================================================
print("🔒 Checking Firewall Ports (Security Groups)...")
try:
    sg_response = ec2_client.describe_security_groups()
    security_groups = sg_response.get('SecurityGroups', [])
    
    for sg in security_groups:
        sg_name = sg.get('GroupName', 'No Name')
        sg_id = sg.get('GroupId')
        scan_results["summary"]["total_checks"] += 1
        
        is_clean = True
        for permission in sg.get('IpPermissions', []):
            from_port = permission.get('FromPort')
            to_port = permission.get('ToPort')
            
            for ip_range in permission.get('IpRanges', []):
                cidr = ip_range.get('CidrIp')
                
                # Check for open Port 22
                if cidr == '0.0.0.0/0' and (from_port == 22 or to_port == 22):
                    print(f"   🚨 {sg_name} ({sg_id}): ALERT! Port 22 (SSH) is open to 0.0.0.0/0")
                    add_vulnerability(
                        service="EC2-Firewall",
                        resource_id=sg_id,
                        severity="CRITICAL",
                        title="Inbound Port 22 (SSH) Open to World",
                        remediation="Modify Security Group inbound rules to restrict Port 22 to your specific IP address."
                    )
                    is_clean = False
                    
        if is_clean:
            print(f"   🟢 {sg_name} ({sg_id}): Safe")
            scan_results["summary"]["passed_checks"] += 1
            
except Exception as e:
    print(f"   ❌ Firewall Error: {str(e)}")

# ==========================================================
# 3. CALCULATING SECURITY SCORE & GENERATING REPORT
# ==========================================================
total = scan_results["summary"]["total_checks"]
failed = scan_results["summary"]["failed_checks"]

if total > 0:
    # Security score is percentage of passed checks
    score = int(((total - failed) / total) * 100)
    scan_results["summary"]["security_score"] = score

print("\n" + "=" * 60)
print(f"📊 REPORT GENERATED! Security Score: {scan_results['summary']['security_score']}%")
print(f"   Total Checks: {total} | Passed: {total - failed} | Failed: {failed}")
print("=" * 60)

# Write results to report.json
try:
    with open("report.json", "w") as json_file:
        json.dump(scan_results, json_file, indent=4)
    print("\n💾 Report successfully saved to 'report.json'!")
except Exception as e:
    print(f"❌ Failed to write JSON report: {str(e)}")