# VELTRIX Cloud Infrastructure (`infrastructure/`)

This directory contains the AWS Serverless Application Model (SAM) definitions and CloudFormation resources for production and staging environments of VELTRIX.

## Overview
- **`template.yaml`**: SAM template defining Amazon DynamoDB on-demand tables, SQS FIFO queues for tamper-evident audit logging, S3 Object Lock (WORM) archival buckets, Cognito User Pool, Secrets Manager secrets, and the DynamoDB Streams detection engine Lambda.
- **`samconfig.toml.example`**: Deployment configuration template for AWS SAM CLI.

## Canonical DynamoDB Table Names & Backend Env Mappings

All three sources (`infrastructure/template.yaml`, `scripts/setup-dynamodb.mjs`, and `backend/src/storage/dynamodb-store.ts`) are aligned to the following table names and GSIs:

| Env Variable | Default Table Name | Global Secondary Indexes |
| :--- | :--- | :--- |
| `DYNAMODB_EVENTS_TABLE` | `Veltrix-SecurityEvents-${env}` | `GSI1-EventTypeIndex`, `GSI2-SourceIpIndex` |
| `DYNAMODB_INCIDENTS_TABLE` | `Veltrix-Incidents-${env}` | `GSI1-StatusRiskIndex` (`GSI1_SK: N`), `GSI2-SeverityIndex` |
| `DYNAMODB_RULES_TABLE` | `Veltrix-DetectionRules-${env}` | `GSI1-CategorySeverityIndex` |
| `DYNAMODB_INDICATORS_TABLE` | `Veltrix-ThreatIndicators-${env}` | `GSI1-SeverityIndex` (`GSI1_SK: S`) |
| `DYNAMODB_RESPONSES_TABLE` | `Veltrix-ResponseExecutions-${env}` | `GSI1-IncidentResponseIndex` |
| `DYNAMODB_AUDIT_TABLE` | `Veltrix-AuditLogs-${env}` | `GSI1-ActorIndex` |
| `DYNAMODB_AUDIT_STATE_TABLE` | `Veltrix-AuditState-${env}` | _(none)_ |
| `DYNAMODB_WEBSITES_TABLE` | `Veltrix-WebsiteAssets-${env}` | `GSI1-StatusDomain`, `GSI2-DomainLookup` |
| `DYNAMODB_INTEGRATIONS_TABLE` | `Veltrix-Integrations-${env}` | `GSI1-ApiKeyLookup` |
| `DYNAMODB_REPLAY_TABLE` | `Veltrix-EvidenceReplay-${env}` | _(none)_ |
| `DYNAMODB_SCANS_TABLE` | `Veltrix-VulnerabilityScans-${env}` | `GSI1-SiteScans`, `GSI2-OrgScanStatus` |
| `DYNAMODB_FINDINGS_TABLE` | `Veltrix-VulnerabilityFindings-${env}` | `GSI1-FindingTriage`, `GSI2-ScanFindings` |

## Legacy Table Migration Note (`Veltrix-Websites-*` -> `Veltrix-WebsiteAssets-*`)

Earlier versions of `infrastructure/template.yaml` created `Veltrix-Websites-${Environment}`, whereas the backend defaults to `Veltrix-WebsiteAssets-${Environment}`.

To preserve existing customer data during an upgrade:
1. Do **not** delete `Veltrix-Websites-${env}` before copying its items.
2. Back up the existing table using DynamoDB Point-in-Time Recovery / On-Demand Backup.
3. Either point existing deployments temporarily to the legacy table by setting `DYNAMODB_WEBSITES_TABLE=Veltrix-Websites-${env}`, **or** copy all items (`PK`, `SK`, `GSI1_*`, `GSI2_*`, and attributes) into `Veltrix-WebsiteAssets-${env}` and verify record counts before switching traffic.
4. Stateful DynamoDB tables and the audit S3 bucket use `DeletionPolicy: Retain` and `UpdateReplacePolicy: Retain` to guard against accidental data loss during CloudFormation updates.

## Deployment Mode Separation
- **Local Development / Offline Simulation (`STORAGE_MODE=memory`):**
  VELTRIX executes entirely in-memory using `MemoryStore` without connecting to AWS or requiring cloud credentials.
- **Cloud Deployment (`STORAGE_MODE=aws`):**
  Validate templates locally first before any authorized staging deployment:
  ```bash
  sam validate --template-file infrastructure/template.yaml
  sam build --template-file infrastructure/template.yaml
  sam deploy --guided --stack-name veltrix-staging
  ```
  Do not deploy to production without explicit change approval and staging verification of scan/finding persistence, pagination, and IAM permissions.
