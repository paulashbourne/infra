# RetroArena incoming mail

Mail for any address at `retroarena.live` goes to one private Gmail inbox.
This includes support, beta review, plus addresses and Bcc deliveries.
The subject names the first matched alias. The X-Original-Recipients
header lists all matched aliases. The forwarder preserves the MIME body
including links and attachments. Usual SES and Gmail size and content
restrictions still apply. The [SES recipient rule](https://docs.aws.amazon.com/ses/latest/dg/receiving-email-concepts.html)
matches the exact domain, excluding subdomains.

This is inbound forwarding. A reply from Gmail can reveal the Gmail address.
Check the author before replying. Only an authenticated DMARC pass with one
valid From mailbox can set Reply-To. The original Reply-To and routing
headers are discarded. Unauthenticated mail is labelled unverified.
The app still sends recovery and support notifications as before.

## Isolation

The `duo-control-feedback` rule set belongs to Duo in us-east-1.
This stack adds just the `retroarena-inbound` rule after `feedback`.
Leave the active set, Duo, the existing RetroArena SES identity and DKIM,
the personal iCloud MX records and the edge and pilot stacks alone.
The only DNS resource here is the apex MX in the RetroArena hosted zone.
Terraform refuses to overwrite an existing MX. Never destroy or deactivate
the shared rule set while either service depends on it.

SES requires TLS and scans messages. The function rejects failed DMARC,
mail without passing virus scans, loops, delivery reports and automatic replies.
Mail must pass the spam check with one narrow exception. SES flagged both of
the app’s own recovery messages on December 21. A GRAY or FAIL spam verdict
can pass only with a passing SES DKIM result, a PASS or GRAY DMARC result,
a single matching envelope and To address, the app's noreply sender, and
the exact plain text recovery template and HTTPS link. The forwarder rebuilds
that body without the original headers or attachments. Repeat the tests when
changing `server/accountAccess.mjs` in RetroArena. Check Gmail Spam as well
as the inbox. Gmail classified one of the two successful deliveries as spam.
Only fixed diagnostic messages are logged.

The function sends from a fixed address. IAM restricts recipients
to the private inbox, storage to the incoming prefix and invocation to this rule.
Processed and filtered messages are deleted from encrypted private S3 storage.
Lambda can retry transient failures. S3 lifecycle schedules remaining objects for
expiry after one day. Logs expire after seven days. Watch Lambda errors, delivery
failures, spam placement and SES quotas. Check failures promptly before expiry.

## Operations

The authoritative local state lives in
`~/git/paulashbourne/infra-retroarena-mail/services/retroarena-mail`.
Never deploy a second copy from an empty state. Protect this directory.
The single `destination` value in `private.auto.tfvars.json` is private and
also appears in plans, local state, Lambda settings and the inline IAM policy.
Never commit or print those files, mail bodies, invite links or reset tokens.

```sh
umask 077
export AWS_REGION=us-east-1
eval "$(aws configure export-credentials --format env)"
python3 -B -m unittest
terraform init -lockfile=readonly
terraform fmt -check
terraform validate
terraform plan -out=tfplan
# Review the full saved plan privately. Check the set and order again before apply.
aws ses describe-active-receipt-rule-set --query '{name:Metadata.Name,rules:Rules[].Name}'
terraform apply tfplan
terraform plan -detailed-exitcode
```

Verify the unchanged Duo rule and existing SES identity, the new rule's
envelope scope, the exact forwarding role restrictions and the MX on both a
public resolver and all authoritative Route 53 servers. Test a unique
alias, confirm receipt at Gmail and check S3 cleanup. SES may create a
setup notification. To pause inbound routing, coordinate removal of this
MX first, allow DNS caches to expire, then disable only this receipt rule.
