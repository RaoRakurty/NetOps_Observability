---
topic: outbound.proxy
question: How do I configure a proxy or a TLS inspection CA for Correlix?
keywords: configure proxy, https proxy, no proxy, outbound network, egress proxy, proxy password, inspection ca, connect directly
---
A platform administrator sets both in Platform → Configuration → Outbound
network. Under Proxy, choose the installation's settings, a direct connection,
or a proxy address with an optional user name and password (sealed, never shown
again), and list the hosts that connect directly. Under Inspection
certificates, paste or upload your gateway's CA certificate. Test connection
then says where a destination fails: DNS, connection, the proxy, or the
certificate. Changes apply at once; the installer's --https-proxy, --no-proxy
and --egress-ca-file set the starting values.
