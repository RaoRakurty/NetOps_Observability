---
topic: notify.sns-credentials
question: Where do the AWS credentials come from?
keywords: aws credentials, access key, secret key, session token, sns, sealed, write-only
---
You enter them here. Create an access key for an AWS IAM user that may publish
to the topic (or send SMS), then paste the access key ID and the secret access
key. Add a session token only for temporary keys. The keys are sealed before
they are stored and are never shown again: leave the fields blank to keep them,
enter a new pair to replace them, or remove them. Saving needs secret sealing,
which is on whenever TLS is enabled.
