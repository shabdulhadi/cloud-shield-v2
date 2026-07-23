import boto3
from botocore.exceptions import ClientError

print("=" * 50)
print("🛡️  CLOUD-SHIELD: S3 COMPLIANCE SCANNER  🛡️")
print("=" * 50)
print("Scanning buckets...\n")

s3_client = boto3.client('s3')

try:
    response = s3_client.list_buckets()
    buckets = response.get('Buckets', [])
    
    if not buckets:
        print("ℹ️  No S3 buckets found in this account.")
    else:
        for bucket in buckets:
            bucket_name = bucket['Name']
            print(f"🔍 Checking Bucket: {bucket_name}...")
            
            try:
                # Retrieve Public Access Block configuration
                public_config = s3_client.get_public_access_block(Bucket=bucket_name)
                config = public_config['PublicAccessBlockConfiguration']
                
                # Check if public access is fully blocked
                if config['BlockPublicAcls'] and config['BlockPublicPolicy']:
                    print(f"   🟢 SAFE: Public Access is blocked.\n")
                else:
                    print(f"   🚨 ALERT: Public Access Block is partially disabled!\n")
                    
            except ClientError as e:
                # Handle cases where no configuration exists (defaults to vulnerable)
                if e.response['Error']['Code'] == 'NoSuchPublicAccessBlockConfiguration':
                    print(f"   🚨 ALERT: No Public Access Block configuration found! This bucket might be PUBLIC.\n")
                else:
                    print(f"   ⚠️  Could not retrieve policy: {e.response['Error']['Message']}\n")
                    
except Exception as e:
    print(f"❌ Error occurred: {str(e)}")

print("=" * 50)
print("Scan Complete!")
print("=" * 50)

