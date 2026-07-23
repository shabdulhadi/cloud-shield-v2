import boto3

print("Trying to connect with AWS")

try:
    
    sts_client = boto3.client('sts')
    
    response = sts_client.get_caller_identity()
    print("\n✅ CONNECTION SUCCESSFUL!")
    print(f"AWS Account ID: {response['Account']}")
    print(f"IAM User ARN: {response['Arn']}")

except Exception as e:
    print("\n❌ CONNECTION FAILED!")
    print(f"Wajah: {str(e)}")