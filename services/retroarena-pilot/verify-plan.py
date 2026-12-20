"""Run on terraform show -json PLAN. Never commit the plan."""
import json
import sys

if not __debug__:
    raise SystemExit("Checks require Python assertions")
plan = json.load(sys.stdin)
resources = {item["address"]: item for item in plan["resource_changes"] if item["mode"] == "managed"}
if any("delete" in r["change"]["actions"] for r in resources.values()):
    sys.exit("Refusing any destructive action")
for resource in resources.values():
    if resource["type"] in ("aws_vpc_peering_connection", "aws_vpn_connection", "aws_nat_gateway",
                             "aws_cloudfront_distribution", "aws_iam_role_policy_attachment", "aws_eip_association"):
        sys.exit("Unexpected cross-network, shared or extra-cost resource")
node = resources["aws_instance.pilot"]["change"]["after"]
assert node["disable_api_termination"] and not node.get("key_name")
assert node["instance_type"] == "t4g.small"
assert node["credit_specification"][0]["cpu_credits"] == "standard"
assert node["root_block_device"][0]["encrypted"]
assert not node["root_block_device"][0]["delete_on_termination"]
assert node["metadata_options"][0]["http_tokens"] == "required"
assert node["metadata_options"][0]["http_put_response_hop_limit"] == 1
rules = resources["aws_security_group.app"]["change"]["after"]
incoming, = rules["ingress"]
outgoing, = rules["egress"]
assert not incoming.get("cidr_blocks") and not incoming.get("ipv6_cidr_blocks")
assert len(incoming["prefix_list_ids"]) == 1
for rule in (incoming, outgoing):
    assert rule["from_port"] == rule["to_port"] == 443 and rule["protocol"] == "tcp"
assert resources["aws_s3_bucket_versioning.store"]["change"]["after"]["versioning_configuration"][0]["status"] == "Enabled"
assert all(resources["aws_s3_bucket_public_access_block.store"]["change"]["after"][key] for key in
           ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"])
print(f"Checked {len(resources)} pilot resources. No planned deletions.")
