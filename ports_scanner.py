import boto3
from botocore.exceptions import ClientError

print("=" * 50)
print("🛡️  CLOUD-SHIELD: FIREWALL PORT AUDITOR  🛡️")
print("=" * 50)
print("Scanning Security Groups for open ports...\n")

# Connect to the EC2 service (which manages Security Groups)
ec2_client = boto3.client('ec2')

try:
    # Retrieve all Security Groups in the region
    response = ec2_client.describe_security_groups()
    security_groups = response.get('SecurityGroups', [])
    
    for sg in security_groups:
        sg_name = sg.get('GroupName', 'No Name')
        sg_id = sg.get('GroupId')
        print(f"🔍 Auditing Security Group: {sg_name} ({sg_id})...")
        
        # Check firewall rules (IpPermissions)
        is_vulnerable = False
        for permission in sg.get('IpPermissions', []):
            from_port = permission.get('FromPort')
            to_port = permission.get('ToPort')
            ip_protocol = permission.get('IpProtocol')
            
            # Check if any rule allows traffic from anywhere (0.0.0.0/0)
            for ip_range in permission.get('IpRanges', []):
                cidr = ip_range.get('CidrIp')
                
                # Check for Port 22 (SSH) open to public
                if cidr == '0.0.0.0/0' and (from_port == 22 or to_port == 22):
                    print(f"   🚨 ALERT: Port {from_port} (SSH) is OPEN to the entire world (0.0.0.0/0)!")
                    is_vulnerable = True
                    
        if not is_vulnerable:
            print("   🟢 SAFE: No dangerous open ports detected.\n")
        else:
            print("") # Empty line for spacing

except Exception as e:
    print(f"❌ Error occurred: {str(e)}")

print("=" * 50)
print("Scan Complete!")
print("=" * 50)