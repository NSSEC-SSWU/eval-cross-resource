# Benchmark Metadata

This directory provides the reviewer-facing catalogs and version metadata used to interpret the controlled benchmark.

## Resource-level condition catalog

`resource_level_conditions.csv` defines all **46 resource-level identifiers** referenced in the paper (for example, `EC2-IMDSV1` and `S3-ENCRYPT`) and maps each identifier to its category, condition definition, and concrete benchmark fixture. The corresponding templates are under `benchmark/resource_level/`.

| Condition ID | Category | Condition |
|---|---|---|
| `APIGW-LOGGING-DISABLED` | Logging / audit | API Gateway stage lacks access logging configuration. |
| `APIGW-NOAUTH` | Public / no-auth access | API Gateway method uses AuthorizationType NONE. |
| `CLOUDFRONT-LOG-DISABLED` | Logging / audit | CloudFront distribution lacks access logging. |
| `CLOUDWATCH-LOG-RETENTION` | Logging / audit | CloudWatch LogGroup lacks an explicit retention period. |
| `COGNITO-UNAUTH` | Public / no-auth access | Cognito identity pool allows unauthenticated identities. |
| `EBS-VOLUME-ENCRYPT` | Encryption / KMS | EBS volume encryption is disabled. |
| `EC2-IMDSV1` | IAM / privilege | EC2 instance permits IMDSv1 because metadata tokens are optional. |
| `EC2-USERDATA-SECRET` | Hardcoded secrets | EC2 UserData contains a static credential or secret value. |
| `ECR-PUBLIC-POLICY` | Public / no-auth access | ECR repository policy permits public or wildcard pull access. |
| `ELB-LOG` | Logging / audit | Load balancer access logging is disabled. |
| `IAM-CRED-EXPOSURE` | IAM / privilege | IAM policy grants broadly scoped credential-creation or federation capabilities. |
| `IAM-DATA-EXFIL` | IAM / privilege | IAM policy grants broadly scoped data-read or exfiltration permissions. |
| `IAM-NOTACTION` | IAM / privilege | IAM Allow statement uses NotAction. |
| `IAM-NOTRESOURCE` | IAM / privilege | IAM Allow statement uses NotResource. |
| `IAM-PERM-MGMT` | IAM / privilege | IAM policy grants broadly scoped permission-management actions. |
| `IAM-PRIVESC-PERM` | IAM / privilege | IAM policy grants actions that can enable privilege escalation. |
| `IAM-TRUST-WILDCARD` | IAM / privilege | IAM role trust policy contains a wildcard principal. |
| `IAM-USER-INLINE` | IAM / privilege | IAM user has a directly attached inline policy. |
| `IAM-WILDCARD` | IAM / privilege | IAM policy grants wildcard Action and wildcard Resource. |
| `IAM-WRITE-ACCESS` | IAM / privilege | IAM policy grants broadly scoped write or destructive permissions. |
| `KMS-KEY-ROTATION` | Encryption / KMS | KMS key automatic rotation is disabled. |
| `KMS-WILDCARD-PRINCIPAL` | Encryption / KMS | KMS key policy grants access to a wildcard principal. |
| `LAMBDA-ENV-ENCRYPT` | Encryption / KMS | Lambda environment variables do not specify a customer-managed KMS key. |
| `LAMBDA-PUBLIC` | Public / no-auth access | Lambda permission allows invocation by a wildcard principal. |
| `LAMBDA-SECRET` | Hardcoded secrets | Lambda environment variables contain a credential or secret value. |
| `LAMBDA-URL-NOAUTH` | Public / no-auth access | Lambda function URL uses AuthType NONE. |
| `NACL-OPEN` | Network exposure | Network ACL ingress allows traffic from 0.0.0.0/0. |
| `RDS-ENCRYPT` | Encryption / KMS | RDS storage encryption is disabled. |
| `RDS-PUBLIC` | Network exposure | RDS resource is configured with PubliclyAccessible set to true. |
| `ROUTE-PUBLIC` | Network exposure | Route table contains a default 0.0.0.0/0 route to an Internet Gateway. |
| `S3-ENCRYPT` | Encryption / KMS | S3 bucket lacks default server-side encryption. |
| `S3-LIFECYCLE` | Config hygiene | S3 bucket lacks a lifecycle configuration. |
| `S3-LOG` | Logging / audit | S3 bucket lacks server access logging. |
| `S3-NOTPRINCIPAL` | S3 exposure | S3 bucket policy contains an Allow statement using NotPrincipal. |
| `S3-PUBLIC-POLICY` | S3 exposure | S3 bucket policy permits public read access. |
| `S3-PUBLIC-WRITE` | S3 exposure | S3 bucket policy permits public write or delete access. |
| `S3-VERSION` | Config hygiene | S3 bucket versioning is not enabled. |
| `SECRET-KMS` | Encryption / KMS | Secrets Manager secret does not specify a customer-managed KMS key. |
| `SG-OPEN` | Network exposure | Security group exposes a database port to the world. |
| `SG-OPEN-PORTS` | Network exposure | Security group exposes administrative ports such as SSH or RDP to the world. |
| `SG-PORT-RANGE` | Config hygiene | Security group ingress permits an overly broad port range. |
| `SSM-PARAM-SECRET` | Hardcoded secrets | Plaintext SSM String parameter contains a credential-like value. |
| `SUBNET-PUBLICIP` | Network exposure | Subnet enables automatic public IP assignment with MapPublicIpOnLaunch. |
| `TRAIL-DISABLED` | Logging / audit | CloudTrail trail has logging disabled. |
| `TRAIL-KMS-ENCRYPT` | Encryption / KMS | CloudTrail trail does not specify a KMS key for log encryption. |
| `TRAIL-LOG-VALIDATION` | Logging / audit | CloudTrail log file validation is disabled. |

## Cross-resource condition catalog

`cross_resource_patterns.csv` is the compact machine-readable catalog for the **32 cross-resource conditions**. The first 17 are the independently defined **Core** conditions; the remaining 15 are scanner-derived **capability probes**. Only the Core conditions are used by the public-corpus candidate miner.

The table below mirrors the explanatory role of the full condition table in the paper while also showing the required relation or binding used by the controlled benchmark. For Core conditions, the condition text below uses the current **threat-qualified** definition; the relation/link column identifies the structural binding that must be resolved.

| Set | Pattern | Condition / probed check | Required relation / link |
|---|---|---|---|
| core | `ELB-PUBLIC-BACKEND` | Internet-facing ELB reaches a backend with independently observable exposure or broad privileges. | ELB/listener/target group -> backend |
| core | `APIGW-LAMBDA-PUBLIC-PATH` | Unauthenticated API reaches Lambda whose execution role permits broad data access or privileged actions. | API method/integration -> Lambda permission/function |
| core | `IAM-PRIVESC-PATH` | Caller has PassRole or role-creation permissions that reach a role with broad privileges. | caller permission -> privileged role |
| core | `EC2-IAM-PRIVESC-PATH` | EC2 obtains broad or sensitive permissions through its instance profile and role. | EC2 -> instance profile -> role -> policy |
| core | `S3-REPLICATION` | Replication sends data cross-account or through broadly scoped destination permissions. | source bucket -> replication role/config -> destination |
| core | `KMS-ROLE-BROAD-GRANT` | Connected role receives broad KMS use or decryption permissions through a grant or key policy. | KMS grant/key policy -> IAM role |
| core | `SUBNET-BACKEND-EXPOSED` | Backend has public network exposure through a default Internet route and unrestricted ingress. | subnet/route table/IGW -> backend |
| core | `COGNITO-IAM-PRIVESC` | Unauthenticated or weakly constrained Cognito identity can assume a role with broad permissions. | identity pool -> role attachment -> role/policy |
| core | `S3-EVENT-LAMBDA` | S3 event invokes Lambda whose execution role permits broad or security-sensitive actions. | bucket notification -> Lambda permission/function |
| core | `SECRET-KMS-WILDCARD-PRINCIPAL` | Secret uses KMS key granting key-use permissions to a wildcard principal. | secret -> KMS key -> key policy principal |
| core | `CLOUDFRONT-S3-PUBLIC-ORIGIN` | CloudFront uses a publicly accessible S3 origin without required OAI/OAC protection. | distribution origin -> S3 public exposure |
| core | `LAMBDA-URL-DATA-ROLE` | Public Lambda URL reaches a function with broad or sensitive data-access permissions. | Lambda URL -> function -> execution role/policy |
| core | `APIGW-S3-PROXY` | Unauthenticated API proxies broad, write, delete, or otherwise security-sensitive S3 operations. | API method/integration -> S3 action/bucket |
| core | `RDS-SG-EXPOSED` | RDS is attached to a security group exposing its database port to an unrestricted source. | RDS -> security group -> public ingress |
| core | `VPC-PEERING-REACHABILITY` | Peer CIDR is routed and permitted by security-group ingress to a sensitive service or resource. | peering route -> peer CIDR -> SG ingress |
| core | `TRAIL-BUCKET-PUBLIC` | CloudTrail delivers logs to a publicly accessible S3 bucket. | trail -> log bucket -> public policy/ACL |
| core | `TRAIL-KMS-WILDCARD-PRINCIPAL` | CloudTrail uses KMS key granting key-use permissions to a wildcard principal. | trail -> KMS key -> key policy principal |
| probe | `APPSYNC-WAF-MISSING` | AppSync API lacks an associated WAF. | GraphQL API-WebACL association absent |
| probe | `SAGEMAKER-BROAD-ROLE` | SageMaker notebook uses a broad IAM role. | notebook -> IAM role/trust policy |
| probe | `RDS-PARAMGROUP-TLS-NOT-REQUIRED` | RDS instance uses a parameter group that does not require TLS. | RDS -> parameter group -> TLS setting |
| probe | `LAMBDA-URL-BROAD-CORS` | Lambda URL permits broad CORS. | function URL -> CORS configuration |
| probe | `VPC-FLOWLOG-MISSING` | VPC lacks an attached FlowLog. | VPC-FlowLog association absent |
| probe | `LAMBDA-ROLE-LOG-PERM-MISSING` | Lambda execution role lacks logging permissions. | Lambda -> role -> logging permission absent |
| probe | `EMR-SECCONFIG-MISSING` | EMR cluster lacks an attached security configuration. | EMR-SecurityConfiguration binding absent |
| probe | `ALB-WAF-MISSING` | ALB lacks an associated WAF. | ALB-WebACL association absent |
| probe | `APIGW-AUTHORIZER-MISSING` | API Gateway entry point lacks an attached authorizer. | API method/API-authorizer binding absent |
| probe | `APIGW-WAF-MISSING` | API Gateway deployment lacks an associated WAF. | API stage/API-WebACL association absent |
| probe | `EC2-SG-SENSITIVE-PORT` | EC2 instance security group exposes a sensitive port. | EC2 -> security group -> public ingress |
| probe | `ELB-SG-SENSITIVE-PORT` | Load balancer security group exposes a sensitive port. | ELB -> security group -> public ingress |
| probe | `VPC-NETWORK-FIREWALL-MISSING` | VPC lacks associated Network Firewall protection. | VPC-firewall protection binding absent |
| probe | `TRAIL-BUCKET-ACCESS-LOG-MISSING` | CloudTrail delivery bucket lacks S3 server access logging. | trail -> bucket -> logging configuration absent |
| probe | `SHIELD-ADVANCED-MISSING` | Protected resource lacks Shield Advanced protection. | resource-Shield protection association absent |

## Other metadata files

- `pattern_id_aliases.csv` maps legacy fixture identifiers to the identifiers used in the manuscript.
- `scanner_versions.txt` records the exact scanner versions used for the reported evaluation.
- `benchmark_checksums.csv` records SHA-256 hashes for the controlled benchmark inputs.
- `refined_code_freeze.sha256` records the refined relation-linked source hashes frozen before held-out control scoring.
