"""Forward matched SES deliveries to one owner inbox. Never log message data."""
import os
import re
from email import policy
from email.headerregistry import Address
from email.parser import BytesParser

import boto3


def mailbox(value):
    if re.fullmatch(r"[A-Za-z0-9_.+%-]{1,64}@[A-Za-z0-9.-]{1,189}", value):
        return value.lower()
    return ""


def recipients(ses, source):
    receipt = ses["receipt"]
    sender = ses["mail"].get("source", "").strip("<>").lower()
    if (not sender or sender == source or sender.partition("@")[0] in ("mailer-daemon", "postmaster")
            or receipt.get("virusVerdict", {}).get("status") != "PASS"
            or receipt.get("spamVerdict", {}).get("status") != "PASS"
            or receipt.get("dmarcVerdict", {}).get("status") == "FAIL"):
        return []
    # Actual matched SMTP envelopes include Bcc, lists and plus addressing.
    domain = source.partition("@")[2]
    aliases = []
    for item in receipt["recipients"]:
        local, _, host = item.rpartition("@")
        if local and local.isprintable() and host.lower() == domain:
            aliases.append(local + "@" + domain)
    return sorted(set(aliases))


def render(raw, aliases, source, destination, authenticated):
    msg = BytesParser(policy=policy.SMTP).parsebytes(raw)
    if ("X-RetroArena-Forwarded" in msg or "X-Duo-Forwarded" in msg or "X-Autoreply" in msg
            or str(msg.get("Auto-Submitted", "")).lower().startswith("auto-replied")
            or msg.get_content_type() in ("multipart/report", "message/delivery-status")):
        return None

    sender = ""
    headers = msg.get_all("From", [])
    if len(headers) == 1 and not headers[0].defects and len(headers[0].addresses) == 1:
        sender = mailbox(headers[0].addresses[0].addr_spec)
    if sender == source:
        return None
    subject = "".join(c for c in str(msg.get("Subject", "")) if c.isprintable())
    # Preserve the MIME body, including HTML links and attachments. Never let
    # untrusted envelope, routing, signature or X-SES-* fields reach SendEmail.
    for key in set(msg.keys()):
        if key.lower() not in {"mime-version", "content-type", "content-transfer-encoding",
                                "content-id", "content-disposition", "content-language"}:
            del msg[key]
    label = sender or "unknown sender"
    if not authenticated:
        label = "unverified " + label
    msg["From"] = Address(display_name=label + " via RetroArena", addr_spec=source)
    msg["To"] = destination
    msg["Auto-Submitted"] = "auto-generated"
    msg["X-RetroArena-Forwarded"] = "1"
    msg["X-Original-Recipients"] = ", ".join(aliases)
    if authenticated and sender and sender != destination:
        msg["Reply-To"] = sender
    suffix = f" +{len(aliases) - 1}" if len(aliases) > 1 else ""
    msg["Subject"] = f"[{aliases[0]}{suffix}] {subject[:250]}"
    return msg.as_bytes()


def receive(record):
    source, destination = mailbox(os.environ["SOURCE"]), mailbox(os.environ["DESTINATION"])
    if not source or not destination.endswith("@gmail.com") or source == destination:
        raise ValueError("Invalid routing configuration")
    ses = record["ses"]
    identifier = ses["mail"]["messageId"]
    if record["eventSource"] != "aws:ses" or not re.fullmatch(r"[a-zA-Z0-9_-]{1,200}", identifier):
        raise ValueError("Invalid receipt")
    s3 = boto3.client("s3")
    obj = dict(Bucket=os.environ["BUCKET"], Key="incoming/" + identifier)
    aliases = [] if identifier == "AMAZON_SES_SETUP_NOTIFICATION" else recipients(ses, source)
    if aliases:
        try:
            raw = s3.get_object(**obj)["Body"].read()
        except s3.exceptions.NoSuchKey:
            # SES writes to S3 first. A completed duplicate can already be gone.
            return
        auth = ses["receipt"].get("dmarcVerdict", {}).get("status") == "PASS"
        data = render(raw, aliases, source, destination, auth)
        if data:
            boto3.client("sesv2").send_email(
                FromEmailAddress=source, Destination={"ToAddresses": [destination]},
                Content={"Raw": {"Data": data}},
            )
    try:
        s3.delete_object(**obj)
    except Exception:
        # Retrying the invocation here would send the same message twice.
        print("Object cleanup deferred to bucket lifecycle")


def handler(event, context):
    try:
        for record in event["Records"]:
            receive(record)
    except Exception as error:
        operation = getattr(error, "operation_name", "")
        code = getattr(error, "response", {}).get("Error", {}).get("Code", "")
        if operation in {"GetObject", "SendEmail"} and re.fullmatch("[A-Za-z0-9]{1,48}", code):
            print(f"{operation} failed ({code})")
        raise RuntimeError("Mail processing failed") from None
