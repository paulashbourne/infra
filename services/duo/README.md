# Duo Control downloads

This independent Terraform stack serves [duo.paulashbourne.com](https://duo.paulashbourne.com) from a private versioned S3 bucket through CloudFront. Route 53 owns the two alias records and ACM validation record. There is no server, session service, analytics SDK or shared dependency on the RetroArena coordinator.

Use the authoritative local state on Paulbase at `~/git/paulashbourne/infra-duo-beta/services/duo`. Keep it in that worktree when updating Git. Never initialize another copy against production without transferring the state securely or importing all existing resources first. State, plans and logs stay out of Git. This stack is independent of the root state.

Run these commands on Paulbase in that directory with the expected AWS account.

```sh
umask 077
terraform init
terraform fmt -check
terraform validate
terraform plan -out=tfplan
# Review changes for this stack only before applying.
terraform apply tfplan
terraform plan -detailed-exitcode
```

The app repository owns the site files. Run its `Scripts/stage-site.sh` against the notarized Mac ZIP. Review the three HTML pages and the versioned ZIP before copying the public staging directory to Paulbase. Run the app repository's `Scripts/publish-site.sh` with the staging directory and this stack's directory. That command publishes only the named files and refuses to replace a different binary at the same version. It requires explicit publication approval.

CloudFront has signed read access only to the three HTML keys and versioned Mac downloads. Every matching object is public through the distribution. Never place secrets, archives, signing material, IPAs, development builds or private test data in this bucket. The website and privacy page use short cache lifetimes. Keep the installer filename immutable and verify its checksum over HTTPS after each update.

For rollback, restore the previous approved HTML object versions from S3. Invalidate affected paths on this distribution for urgent changes. To withdraw a ZIP, remove the active object version by adding a delete marker, invalidate the download path, remove links and check the public response. Do not change registrar nameservers or the root zone.
