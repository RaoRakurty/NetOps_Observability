---
topic: tls.certificates
question: What do these certificate states mean?
keywords: certificate expiry, encryption off, internal tls, no certificate, dashboard certificate, transport security
---
Every five minutes Correlix connects to each of its own services and reads the
certificate it presents. "No answer" means the service could not be reached, so
nothing is known about its certificate. "No certificate" means it answered and
presented none. Internal certificates renew by themselves. The dashboard
certificate does not: replace it before it expires. "Valid" says the certificate
has time left, not who issued it. "Off" means traffic between Correlix services
is not encrypted; turn it on with the installer. Only platform administrators
see this list.
