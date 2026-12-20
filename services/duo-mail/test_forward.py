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


SOURCE = "feedback@example.com"
DEST = "private@example.net"
FROM = "tester@example.org"
OBJ = {"Bucket": "test", "Key": "incoming/abc-123"}


class TestFeedback(unittest.TestCase):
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
        self.assertEqual(msg["From"], SOURCE)
        self.assertEqual(msg["To"], DEST)
        self.assertNotIn("Cc", msg)
        self.assertNotIn("Bcc", msg)
        return msg

    def test_screenshots_only(self):
        png = b"\x89PNG\r\n\x1a\nexample"
        self.msg.add_attachment(png, maintype="image", subtype="png", filename="hidden.bin")
        self.msg.add_attachment(b"other", maintype="image", subtype="png")
        self.msg.add_attachment(b"script", maintype="application", subtype="octet-stream")
        msg = self.forwarded()
        self.assertEqual(msg["Reply-To"], FROM)
        self.assertIn("Connection issue 📲", msg["Subject"])
        self.assertIn("Drag failed", msg.get_body().get_content())
        self.assertEqual([a.get_content() for a in msg.iter_attachments()], [png])

    def test_html_only(self):
        self.msg.set_content("<p>Try &amp; report</p>", subtype="html")
        del self.receipt["dmarcVerdict"]
        msg = self.forwarded()
        self.assertNotIn("Reply-To", msg)
        self.assertEqual(msg.get_content_type(), "text/plain")
        self.assertIn("Try & report", msg.get_content())

    def test_filtered_before_fetch(self):
        for key, value in (("recipients", ["other@example.com"]), ("spamVerdict", {"status": "FAIL"}),
                           ("virusVerdict", {"status": "FAIL"}), ("dmarcVerdict", {"status": "FAIL"})):
            with self.subTest(key=key), patch.dict(self.receipt, {key: value}):
                self.invoke()
                self.s3.delete_object.assert_called_with(**OBJ)
        for sender in ("<>", "mailer-daemon@example.net", SOURCE):
            with patch.dict(self.envelope, source=sender):
                self.invoke()
        with patch.dict(self.envelope, messageId="AMAZON_SES_SETUP_NOTIFICATION"):
            self.invoke()
        self.s3.get_object.assert_not_called()
        self.mail.send_email.assert_not_called()
        self.assertEqual(self.s3.delete_object.call_count, 8)

    def test_loop_and_auto_reply(self):
        for header, value in (("X-Duo-Forwarded", "1"), ("Auto-Submitted", "auto-replied")):
            self.msg[header] = value
            self.invoke()
            del self.msg[header]
        self.mail.send_email.assert_not_called()
        self.assertEqual(self.s3.delete_object.call_count, 2)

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
            with self.assertRaisesRegex(RuntimeError, "^Feedback processing failed$"):
                self.invoke()
            log.assert_called_once_with("SendEmail failed (AccessDenied)")
        self.s3.delete_object.assert_not_called()


if __name__ == "__main__":
    unittest.main()
