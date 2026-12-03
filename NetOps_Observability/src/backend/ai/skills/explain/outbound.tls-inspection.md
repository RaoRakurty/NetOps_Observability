---
topic: outbound.tls-inspection
question: Why are my advisory sources or integrations unreachable with "certificate signed by unknown authority"?
keywords: tls inspection detected, certificate signed by unknown authority, advisory sources unreachable, inspection ca, ssl inspection, zscaler, netskope, versa, trust this ca
---
Your network inspects TLS: a gateway decrypts outbound HTTPS and re-signs each
certificate with its own certificate authority, which Correlix does not trust.
Every outbound feature then fails the same way — advisory sources, Iris models,
cloud connectors, ticketing and notifications. A platform administrator fixes it
once in Platform → Configuration → Outbound network: Test connection shows the
certificates presented, and Trust this CA adds your gateway's CA after you
confirm its fingerprint (or upload the CA from your security team). Certificate
checking is never turned off, and the CA is trusted for outbound connections
only.
