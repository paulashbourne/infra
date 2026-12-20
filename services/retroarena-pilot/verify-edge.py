"""Consume a targeted edge plan via stdin. Never echo header values or function code."""
import json
import sys

if not __debug__:
    raise SystemExit("Checks require Python assertions")
plan = json.load(sys.stdin)
allowed = {"aws_cloudfront_distribution.site", "aws_cloudfront_function.spa_rewrite"}
seen = False
for entry in plan["resource_changes"]:
    if entry["mode"] != "managed":
        continue
    change = entry["change"]
    if change["actions"] != ["no-op"]:
        assert entry["address"] in allowed and change["actions"] == ["update"], entry["address"]
    if entry["address"] == "aws_cloudfront_function.spa_rewrite":
        old, new = [change[stage]["code"].splitlines() for stage in ("before", "after")]
        assert len(old) == len(new)
        for a, b in zip(old, new):
            if a != b:
                assert b.strip() == 'var expectedPassword = "";'
    if entry["address"] != "aws_cloudfront_distribution.site":
        continue
    seen = True
    before, after = change["before"], change["after"]
    assert {k for k in before if before[k] != after.get(k)} <= {"origin", "ordered_cache_behavior"}
    assert [x for x in before["origin"] if x["origin_id"] == "frontend-s3"] == [
        x for x in after["origin"] if x["origin_id"] == "frontend-s3"]
    origin, = [x for x in after["origin"] if x["origin_id"] == "coordinator-http"]
    assert origin["domain_name"] == "origin.retroarena.live"
    config, = origin["custom_origin_config"]
    assert config["origin_protocol_policy"] == "https-only" and config["https_port"] == 443
    header, = origin["custom_header"]
    assert header["name"].lower() == "x-retroarena-origin" and len(header["value"]) == 43
    routes = after["ordered_cache_behavior"]
    assert {x["path_pattern"] for x in routes} == {"api/*", "ws/*"}
    for route in routes:
        assert route["target_origin_id"] == origin["origin_id"] and route["viewer_protocol_policy"] == "https-only"
        expected = next(x for x in before["ordered_cache_behavior"] if x["path_pattern"] == route["path_pattern"])
        assert route == dict(expected, viewer_protocol_policy="https-only")
assert seen
print("Verified an authenticated TLS origin for API and sockets with no shared host changes.")
