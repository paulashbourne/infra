# Duo Control beta feedback

`feedback@duo.paulashbourne.com` forwards to one private Gmail inbox. This is
an incoming alias. Replies from Gmail disclose the Gmail sender address.
The download site, root DNS stack and other apps use separate state.

SES in us-east-1 verifies the Duo subdomain with three DKIM records. Only the
subdomain gets an MX record. SES accepts TLS mail to the feedback address and
scans it before placing a temporary copy in a private, encrypted bucket. The
Lambda role can read and delete only incoming mail and send only from this
alias to the configured inbox. It cannot list the bucket or add recipients.

The forwarder requires passing spam and virus checks. It drops DMARC failures,
bounces and loops. It sends up to 200,000 characters of plain text and 8 MiB of
PNG or JPEG images. Other attachments are omitted. It sets Reply-To to a single
valid From address only on DMARC pass. Check the sender before replying.
It deletes processed and filtered messages. If processing fails, Lambda can
retry. The bucket expires leftover objects after one day under S3 lifecycle
timing. Lambda logs expire after seven days. Monitor Lambda errors, Gmail spam
and SES delivery health when testing.

## Operations

Use the authoritative local state in
`~/git/paulashbourne/infra-duo-beta/services/duo-mail` on Paulbase.
Keep the directory private. The ignored `private.auto.tfvars.json` supplies
`destination`. The address also appears in state, saved plans, Lambda settings
and the inline IAM policy. Keep those out of source control.

```sh
umask 077
export AWS_REGION=us-east-1
eval "$(aws configure export-credentials --format env)"
python3 -B -m unittest
terraform init
terraform fmt -check
terraform validate
terraform plan -out=tfplan
# Review the saved plan. Stop if another service owns the active rule set.
aws ses describe-active-receipt-rule-set --query Metadata.Name
terraform apply tfplan
terraform plan -detailed-exitcode
```

SES supports a single active receipt rule set per region. The plan checks
for an existing unrelated set. Confirm again immediately before apply and
avoid concurrent changes. If another service needs inbound mail, coordinate
the shared rule set before making changes. To pause just this alias, disable
its receipt rule without changing the regional active set.

Check `aws sesv2 get-email-identity --email-identity duo.paulashbourne.com`
for successful verification and DKIM status. Compare MX and DKIM records on
the public resolver and Route 53 authoritative servers. Test with a unique
plain text message from a separate address to the feedback alias. Confirm
the forwarded copy arrived in the owner inbox and the temporary message
object was removed. SES may write an initial bucket setup notification.
