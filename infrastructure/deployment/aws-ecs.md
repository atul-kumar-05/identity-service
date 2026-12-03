# AWS Production Deployment Architecture

## Recommended Topology
- **Compute**: Amazon ECS (Fargate) running `identity-service` and `admin-dashboard` behind an Application Load Balancer (ALB) with AWS ACM TLS 1.3 certificates.
- **Database**: Amazon RDS for PostgreSQL 16 (Multi-AZ, encrypted with KMS, automated backups).
- **Cache & Rate Limiting**: Amazon ElastiCache for Redis (TLS + AUTH enabled).
- **Secrets & Signing Keys**:
  - `DATABASE_URL` and `KEY_ENCRYPTION_KEY` stored in AWS Secrets Manager and injected as ECS task secrets.
  - Production RS256 private signing keys should use an **AWS KMS** asymmetric signing backend (`RSA_2048` / `RSASSA_PKCS1_V1_5_SHA_256`) so private keys never leave FIPS 140-3 HSMs.
- **Observability**: Structured JSON logs (`LOG_FORMAT=json`) shipped to CloudWatch Logs; `/metrics` scraped by Amazon Managed Service for Prometheus.
