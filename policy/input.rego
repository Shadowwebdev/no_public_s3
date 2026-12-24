package s3policy

deny contains msg if {
  input.resource_type == "aws_s3_bucket"
  input.acl == "public-read"
  msg := "S3 buckets cannot be publicly readable (acl: public-read)"
}
