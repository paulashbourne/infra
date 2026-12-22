"""Run with python3 -B -m unittest. All AWS calls are mocked."""
import os
import sys
import unittest
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from unittest.mock import Mock, patch

with patch.dict(sys.modules, boto3=Mock()):
    import forward


SOURCE = "forwarder@example.com"
DEST = "private@gmail.com"
FROM = "tester@example.org"
OBJ = {"Bucket": "test", "Key": "incoming/abc-123"}


class TestForwarder(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, SOURCE=SOURCE, DESTINATION=DEST, BUCKET=OBJ["Bucket"])
        env.start()
        self.addCleanup(env.stop)
        self.s3, self.mail = Mock(), Mock()
        self.s3.get_object.return_value = {"Body": Mock()}
        forward.boto3.client.side_effect = {"s3": self.s3, "sesv2": self.mail}.__getitem__
        self.receipt = {"recipients": [SOURCE], "spamVerdict": {"status": "PASS"},
                        "virusVerdict": {"status": "PASS"}, "dmarcVerdict": {"status": "PASS"}}
        self.envelope = {"source": FROM, "messageId": "abc-123"}
        self.event = {"Records": [{"eventSource": "aws:ses",
                                   "ses": {"mail": self.envelope, "receipt": self.receipt}}]}
        self.msg = EmailMessage()
        self.msg["From"] = FROM
        self.msg["Subject"] = "Connection issue 📲"
        self.msg["To"] = "someone@example.org"
        self.msg["Cc"] = "third@example.org"
        self.msg["Bcc"] = "fourth@example.org"
        self.msg["Reply-To"] = "another@example.org"
        self.msg.set_content("Drag failed")

    def invoke(self):
        self.s3.get_object.return_value["Body"].read.return_value = self.msg.as_bytes()
        forward.handler(self.event, None)

    def forwarded(self):
        self.invoke()
        self.s3.get_object.assert_called_once_with(**OBJ)
        self.s3.delete_object.assert_called_once_with(**OBJ)
        self.mail.send_email.assert_called_once()
        data = self.mail.send_email.call_args.kwargs
        self.assertEqual(data["FromEmailAddress"], SOURCE)
        self.assertEqual(data["Destination"], {"ToAddresses": [DEST]})
        msg = BytesParser(policy=policy.default).parsebytes(data["Content"]["Raw"]["Data"])
        self.assertEqual(msg["From"].addresses[0].addr_spec, SOURCE)
        self.assertEqual(msg["To"], DEST)
        self.assertNotIn("Cc", msg)
        self.assertNotIn("Bcc", msg)
        return msg

    def test_bcc_mixed_envelopes_and_routing_headers(self):
        self.receipt["recipients"] = ["review+host@EXAMPLE.COM", "x@example.com.evil",
                                      "x@sub.example.com", "other@example.com", "other@example.com"]
        self.envelope["destination"] = ["notmatched@example.com"]
        self.msg["X-SES-CONFIGURATION-SET"] = "attacker"
        self.msg["Return-Path"] = "<attacker@example.org>"
        self.msg["DKIM-Signature"] = "stale"
        msg = self.forwarded()
        self.assertEqual(msg["X-Original-Recipients"], "other@example.com, review+host@example.com")
        self.assertIn("[other@example.com +1]", msg["Subject"])
        for header in ("Return-Path", "DKIM-Signature", "X-SES-CONFIGURATION-SET"):
            self.assertNotIn(header, msg)

    def test_attachments(self):
        png = b"\x89PNG\r\n\x1a\nexample"
        self.msg.add_attachment(png, maintype="image", subtype="png", filename="hidden.bin")
        self.msg.add_attachment(b"other", maintype="image", subtype="png")
        self.msg.add_attachment(b"script", maintype="application", subtype="octet-stream")
        msg = self.forwarded()
        self.assertEqual(msg["Reply-To"], FROM)
        self.assertIn("Connection issue 📲", msg["Subject"])
        self.assertIn("Drag failed", msg.get_body().get_content())
        self.assertEqual([a.get_content() for a in msg.iter_attachments()], [png, b"other", b"script"])

    def test_html_only(self):
        self.msg.set_content('<a href="https://example.com/test">Verify</a>', subtype="html")
        del self.receipt["dmarcVerdict"]
        msg = self.forwarded()
        self.assertNotIn("Reply-To", msg)
        self.assertEqual(msg.get_content_type(), "text/html")
        self.assertIn("unverified", str(msg["From"]))
        self.assertIn("https://example.com/test", msg.get_content())

    def test_filtered_before_fetch(self):
        for key, value in (("recipients", ["other@sub.example.com"]), ("spamVerdict", {"status": "FAIL"}),
                           ("virusVerdict", {"status": "FAIL"}), ("dmarcVerdict", {"status": "FAIL"})):
            with self.subTest(key=key), patch.dict(self.receipt, {key: value}):
                self.invoke()
                self.s3.delete_object.assert_called_with(**OBJ)
        for sender in ("<>", "mailer-daemon@example.net", "postmaster@example.net", SOURCE):
            with patch.dict(self.envelope, source=sender):
                self.invoke()
        with patch.dict(self.envelope, messageId="AMAZON_SES_SETUP_NOTIFICATION"):
            self.invoke()
        self.s3.get_object.assert_not_called()
        self.mail.send_email.assert_not_called()
        self.assertEqual(self.s3.delete_object.call_count, 9)

    def test_loop_and_auto_reply(self):
        for header, value in (("X-RetroArena-Forwarded", "1"), ("X-Duo-Forwarded", "1"), ("Auto-Submitted", "auto-replied")):
            self.msg[header] = value
            self.invoke()
            del self.msg[header]
        self.mail.send_email.assert_not_called()
        self.assertEqual(self.s3.delete_object.call_count, 3)

    def test_bad_destination(self):
        with patch.dict(os.environ, DESTINATION=DEST + ",other@example.net"):
            with self.assertRaises(RuntimeError):
                self.invoke()
        self.s3.get_object.assert_not_called()
        self.mail.send_email.assert_not_called()

    def test_preserve_on_send_failure(self):
        error = RuntimeError("Private details")
        error.operation_name = "SendEmail"
        error.response = {"Error": {"Code": "AccessDenied", "Message": DEST}}
        self.mail.send_email.side_effect = error
        with patch("builtins.print") as log:
            with self.assertRaisesRegex(RuntimeError, "^Mail processing failed$"):
                self.invoke()
            log.assert_called_once_with("SendEmail failed (AccessDenied)")
        self.s3.delete_object.assert_not_called()

    def test_recovery_email_is_allowed(self):
        del self.msg["From"]
        self.msg["From"] = "noreply@example.com"
        self.msg["Auto-Submitted"] = "auto-generated"
        self.receipt["recipients"] = ["reviewguest@example.com"]
        self.envelope["source"] = "bounce@example.net"
        self.assertIn("[reviewguest@example.com]", self.forwarded()["Subject"])

    def test_duplicate_no_key(self):
        class Gone(Exception):
            pass
        self.s3.exceptions.NoSuchKey = Gone
        self.s3.get_object.side_effect = Gone()
        self.invoke()
        self.mail.send_email.assert_not_called()

    def test_cleanup_failure_no_retry(self):
        self.s3.delete_object.side_effect = RuntimeError(DEST)
        with patch("builtins.print") as log:
            self.forwarded()
            self.assertEqual([c.args[0] for c in log.call_args_list],
                             ["Forward accepted by SES", "Object cleanup deferred to bucket lifecycle"])

    def test_reject_bad_event(self):
        with patch.dict(self.envelope, messageId="../origin"):
            with self.assertRaises(RuntimeError):
                self.invoke()
        self.s3.get_object.assert_not_called()
        self.s3.delete_object.assert_not_called()
        self.mail.send_email.assert_not_called()


    def set_recovery(self):
        self.msg = EmailMessage()
        self.msg["From"] = "noreply@retroarena.live"
        self.msg["To"] = SOURCE
        self.msg["Subject"] = "Reset your RetroArena password"
        self.msg.set_content("Use this link within 30 minutes to choose a new password:\n\n"
                             "https://retroarena.live/reset-password#token=" + "A" * 43 +
                             "\n\nIf you did not request this, you can ignore this email.")
        self.receipt["spamVerdict"] = {"status": "GRAY"}
        self.receipt["dkimVerdict"] = {"status": "PASS"}
        self.receipt["dmarcVerdict"] = {"status": "GRAY"}

    def test_signed_plain_text_reset(self):
        self.set_recovery()
        with patch("builtins.print") as log:
            result = self.forwarded()
        self.assertIn("token=" + "A" * 43, result.get_content())
        self.assertNotIn("token=", str(log.call_args_list))
        self.assertNotIn("Reply-To", result)

    def test_no_general_spam_exception(self):
        self.set_recovery()
        for key, verdict in (("virusVerdict", "FAIL"), ("dmarcVerdict", "FAIL"),
                             ("dkimVerdict", "GRAY"), ("spamVerdict", "PROCESSING_FAILED")):
            with patch.dict(self.receipt, {key: {"status": verdict}}):
                self.invoke()
        for field in ("From", "To", "Subject"):
            self.set_recovery()
            self.msg.replace_header(field, "other@example.net")
            self.invoke()
        self.set_recovery()
        self.msg.set_content(self.msg.get_content().replace("retroarena.live/", "other.example/"))
        self.invoke()
        self.set_recovery()
        self.msg.add_attachment(b"other", maintype="application", subtype="octet-stream")
        self.invoke()
        self.mail.send_email.assert_not_called()


if __name__ == "__main__":
    unittest.main()
