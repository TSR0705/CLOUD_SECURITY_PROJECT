echo "=== S3-1. Bucket versioning status ==="
for b in sug-quarantine-local sug-clean-local sug-audit-local; do
  printf "%s: " "$b"; awslocal s3api get-bucket-versioning --bucket "$b" --output text
done
echo "=== S3-2. Latest clean-zone object versions (max 5) ==="
awslocal s3api list-object-versions --bucket sug-clean-local --max-items 5 \
  --query 'Versions[].[Key,VersionId,Size,IsLatest]' --output table
K=$(awslocal s3api list-objects-v2 --bucket sug-clean-local --max-items 1 --query 'Contents[0].Key' --output text)
echo "=== S3-3. First 96 bytes of a trusted (clean) object: $K ==="
awslocal s3 cp "s3://sug-clean-local/$K" /tmp/clean.bin >/dev/null 2>&1 && od -A x -t x1z -N 96 /tmp/clean.bin
echo "=== S3-4. Object metadata (head-object) ==="
awslocal s3api head-object --bucket sug-clean-local --key "$K" --output json
