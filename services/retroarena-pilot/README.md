# RetroArena isolated coordinator

This stack owns one Graviton `t4g.small` (2 GiB) with standard CPU credits in us-east-1, a dedicated VPC and subnet, an Elastic IP, the origin DNS name and exportable certificate, the host and application roles, a KMS key, a versioned recovery bucket and three alarms. The web distribution, identity DNS, SES domain and two managed TURN channels belong to [the edge stack](../retroarena/README.md). The application repository owns systemd, nginx, backup and release code in `scripts/pilot`.

The [T4g trial](https://aws.amazon.com/ec2/instance-types/t4/) includes 750 hours per month across regions through December 31, 2027. Check aggregate usage and review the instance size before expiry. The regular small rate is twice the micro rate. For a resize, update the size check in `verify-plan.py` with the Terraform setting, retain standard CPU credits and verify an in-place change. Take a versioned backup and check for active sessions before stopping the single writer. Confirm the same instance, encrypted root volume, Elastic IP and origin DNS after startup.

## Safe changes

Local state is authoritative. Use the account specified by the provider. Keep a private, encrypted copy of both stacks’ state, protect the files with mode 0600, and never commit plans, state, credentials or the origin key. Never casually initialize a replacement state over existing resources. The instance, KMS key, bucket and shared node have separate lifetimes.

```sh
umask 077
terraform init
terraform fmt -check
terraform validate
plan_dir=$(mktemp -d)
terraform plan -out="$plan_dir/pilot"
terraform show -json "$plan_dir/pilot" | python3 verify-plan.py
```

Review the saved plan privately before applying it. The verifier checks for resource deletion, cross-network links, unprotected disks, extra ports and storage exposure. It does not replace a review of IAM or a cost estimate. The account has other workloads. Leave the default VPC, personal hosted zones and shared proxy alone. Never connect this machine to Tailscale. The only ingress is HTTPS from CloudFront’s origin fleet. Application traffic also needs the secret header.

The app is a single writer and uses encrypted local storage. Its user has no sudo, SSH or instance metadata access. The host role refreshes separate one-hour application credentials every 15 minutes. The application may read the TURN parameter, issue relay credentials and send recovery mail from the verified sender. Keep backup read, delete, DNS management and certificate export out of that role. The host can create new backups but cannot read old ones. Bucket versioning and conditional writes protect against accidental overwrite. An account administrator can still delete versions.

The instance firewall permits outbound TCP 443. The app has a second systemd filter limited to the published AWS ranges in Virginia and Oregon, one VPC resolver and loopback. nginx cannot reach link-local addresses. System updates and SSM need continued egress. Do not describe this as a private subnet or AWS account isolation. No NAT gateway, cross-VPC link, load balancer or database is billed.

## Deployment and recovery

Follow `docs/2026-12-10-production-operations.md` in RetroArena. The Terraform output `pilot` is the contract for `pilotctl.py`. Provisioning by itself does not install or bootstrap the service. Do not run cloud-init from the personal host. For a replacement, keep traffic off the new node until the store is restored, validated and backed up. Preserve the old disk and the key. Replace only the failed compute resource after reviewing the termination protections. A replacement must still have the pilot service tag, VPC, profile, no SSH key, IMDSv2 and the expected security group.

Recheck backup inventory by exact version, disk space, patch results, certificate renewal and both credential regions after any significant change. Alarms target the encrypted SNS topic in `alert_topic`. The operator confirmed the email subscription and received a test message on December 10. Recheck after configuration changes. A healthy metric says nothing about email confirmation.
