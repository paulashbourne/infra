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
    if not sender or sender == source or sender.partition("@")[0] in ("mailer-daemon", "postmaster"):
        print("Filtered bounce or loop")
        return []
    if receipt.get("virusVerdict", {}).get("status") != "PASS":
        print("Filtered virus verdict")
        return []
    spam = receipt.get("spamVerdict", {}).get("status")
    if spam != "PASS" and (spam not in {"GRAY", "FAIL"} or
                           receipt.get("dkimVerdict", {}).get("status") != "PASS" or
                           receipt.get("dmarcVerdict", {}).get("status") not in {"GRAY", "PASS"}):
        print("Filtered spam verdict")
        return []
    if receipt.get("dmarcVerdict", {}).get("status") == "FAIL":
        print("Filtered DMARC failure")
        return []
    # Actual matched SMTP envelopes include Bcc, lists and plus addressing.
    domain = source.partition("@")[2]
    aliases = []
    for item in receipt["recipients"]:
        local, _, host = item.rpartition("@")
        if local and local.isprintable() and host.lower() == domain:
            aliases.append(local + "@" + domain)
    if not aliases:
        print("Filtered unmatched domain")
    return sorted(set(aliases))


def recovery_text(msg, sender, aliases):
    # SES sometimes classifies our plain text reset mail as spam. Only a
    # signed, single-part copy of the coordinator's exact template qualifies.
    if (sender != "noreply@retroarena.live" or len(aliases) != 1
            or len(msg.get_all("To", [])) != 1 or str(msg["To"]).lower() != aliases[0].lower()
            or msg.get_content_type() != "text/plain" or msg.is_multipart()
            or msg.get_content_disposition() or msg.defects
            or msg.get_all("Subject", []) != ["Reset your RetroArena password"]):
        return None
    body = msg.get_payload(decode=True).replace(b"\r\n", b"\n").rstrip(b"\n")
    if re.fullmatch(
        rb"Use this link within 30 minutes to choose a new password:\n\n"
        rb"https://retroarena[.]live/reset-password#token=[A-Za-z0-9_-]{43}\n\n"
        rb"If you did not request this, you can ignore this email[.]", body
    ):
        return body.decode("ascii")
    return None


def render(raw, aliases, source, destination, receipt):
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
    authenticated = receipt.get("dmarcVerdict", {}).get("status") == "PASS"
    if receipt.get("spamVerdict", {}).get("status") != "PASS":
        text = recovery_text(msg, sender, aliases)
        if not text:
            return None
        # Do not relay any HTML, headers or attachments from this path.
        msg.clear()
        msg.set_content(text)
        print("Verified signed recovery template")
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
            print("Object already removed")
            return
        data = render(raw, aliases, source, destination, ses["receipt"])
        if data:
            boto3.client("sesv2").send_email(
                FromEmailAddress=source, Destination={"ToAddresses": [destination]},
                Content={"Raw": {"Data": data}},
            )
            print("Forward accepted by SES")
        else:
            print("Filtered message content")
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
