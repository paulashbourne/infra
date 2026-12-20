"""Receive SES feedback from S3. Only the configured inbox can receive forwards."""
import os
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from html.parser import HTMLParser

import boto3


class TextOnly(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data.strip())


def address(value):
    # Restrict configuration and replies to one conventional ASCII mailbox.
    if re.fullmatch(r"[A-Za-z0-9_.+%-]{1,64}@[A-Za-z0-9.-]{1,189}", value):
        return value.lower()
    return ""


def allowed(ses, source):
    receipt = ses["receipt"]
    sender = ses["mail"].get("source", "").strip("<>").lower()
    return (
        source in (item.lower() for item in receipt["recipients"])
        and sender and sender != source
        and sender.partition("@")[0] not in ("mailer-daemon", "postmaster")
        and receipt.get("virusVerdict", {}).get("status") == "PASS"
        and receipt.get("spamVerdict", {}).get("status") == "PASS"
        and receipt.get("dmarcVerdict", {}).get("status") != "FAIL"
    )


def render(raw, source, destination, authenticated):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if ("X-Duo-Forwarded" in msg or "X-Autoreply" in msg
            or str(msg.get("Auto-Submitted", "")).lower().startswith("auto-replied")
            or msg.get_content_type() in ("multipart/report", "message/delivery-status")):
        return None

    sender = ""
    headers = msg.get_all("From", [])
    if len(headers) == 1 and not headers[0].defects and len(headers[0].addresses) == 1:
        sender = address(headers[0].addresses[0].addr_spec)
    if sender == source:
        return None

    out = EmailMessage(policy=policy.SMTP)
    out["From"] = source
    out["To"] = destination
    out["Auto-Submitted"] = "auto-generated"
    out["X-Duo-Forwarded"] = "1"
    if authenticated and sender and sender != destination:
        out["Reply-To"] = sender
    subject = "".join(c for c in str(msg.get("Subject", "")) if c.isprintable())
    out["Subject"] = "[Duo feedback] " + subject[:180]

    text = ""
    body = msg.get_body(preferencelist=("plain", "html"))
    if body:
        try:
            text = body.get_content()
        except LookupError:
            text = body.get_payload(decode=True).decode("utf-8", "replace")
        if body.get_content_type() == "text/html":
            parser = TextOnly()
            parser.feed(text)
            parser.close()
            text = "\n".join(part for part in parser.parts if part)
    prefix = f"From {sender or '(unknown)'}"
    if not out["Reply-To"]:
        prefix += " (check sender before replying)"
    out.set_content(f"{prefix}\n\n{text[:200_000]}", cte="quoted-printable")

    # Keep screenshots, never the sender's filenames, executable files or HTML.
    budget = 8 * 1024 * 1024
    images = {"png": b"\x89PNG\r\n\x1a\n", "jpeg": b"\xff\xd8\xff"}
    for i, part in enumerate(msg.walk()):
        kind = part.get_content_subtype()
        if part.get_content_maintype() != "image" or kind not in images:
            continue
        image = part.get_payload(decode=True)
        if image and len(image) <= budget and image.startswith(images[kind]):
            out.add_attachment(image, maintype="image", subtype=kind, filename=f"image-{i}.{kind}")
            budget -= len(image)
    return out.as_bytes()


def receive(record):
    source, destination = address(os.environ["SOURCE"]), address(os.environ["DESTINATION"])
    if not source or not destination or source == destination:
        raise ValueError("Invalid mailbox configuration")
    ses = record["ses"]
    identifier = ses["mail"]["messageId"]
    if record["eventSource"] != "aws:ses" or not re.fullmatch(r"[a-zA-Z0-9_-]{1,200}", identifier):
        raise ValueError("Invalid receipt")
    s3 = boto3.client("s3")
    obj = dict(Bucket=os.environ["BUCKET"], Key="incoming/" + identifier)
    if identifier != "AMAZON_SES_SETUP_NOTIFICATION" and allowed(ses, source):
        raw = s3.get_object(**obj)["Body"].read()
        authenticated = ses["receipt"].get("dmarcVerdict", {}).get("status") == "PASS"
        data = render(raw, source, destination, authenticated)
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
        # Keep the operation and code for diagnosis, never the provider message.
        operation = getattr(error, "operation_name", "")
        code = getattr(error, "response", {}).get("Error", {}).get("Code", "")
        if operation in {"GetObject", "SendEmail"} and re.fullmatch("[A-Za-z0-9]{1,48}", code):
            print(f"{operation} failed ({code})")
        raise RuntimeError("Feedback processing failed") from None
