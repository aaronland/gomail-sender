# gomail-sender

Package sender provides a common interface for creating new `aaronland/gomail/v2` instances using a URI-based syntax.

## Documentation

[![Go Reference](https://pkg.go.dev/badge/github.com/aaronland/gomail-sender.svg)](https://pkg.go.dev/github.com/aaronland/gomail-sender/v2)

## Example

```
import (
	"context"
	
	"github.com/aaronland/gomail/v2"
	"github.com/aaronland/gomail-sender/v2"			
)

func main(){

	ctx := context.Background()
	s, _ := sender.NewSender(ctx, "stdout://")

	msg := gomail.NewMessage()
	msg.SetBody("text/plain", "Hello world.")
	msg.SetHeader("From", "from@example.com")
	msg.SetHeader("To", "to@example.com")
	msg.SetHeader("Subject", "Stdout sender")
	
	gomail.Send(s, msg)
}
```

_Error handling removed for the sake of brevity._

## Direct delivery (`direct://`)

The direct sender signs messages with DKIM and connects to the recipient domain's
MX hosts on TCP port 25. It does not use a relay or accept incoming mail. Use it
from a host with a stable public egress IP and outbound port 25 access. If your
provider blocks port 25 or you need a delivery queue and long-running retries,
use a mail relay or a dedicated MTA instead.

### 1. Set up the sending host and DNS

Replace `example.com`, `mail.example.com`, and `203.0.113.10` below with your
sending domain, SMTP hostname, and public egress IP. Use the SMTP hostname as
`helo`. Configure forward and reverse DNS for each IP the host sends from.

| DNS name | Type | Example / purpose |
| --- | --- | --- |
| `mail.example.com` | `A` / `AAAA` | Point to the public sending IP (`203.0.113.10` in this IPv4 example). Publish an `AAAA` only if you also operate IPv6 for this host. |
| Reverse record for the sending IP | `PTR` | Ask your hosting provider to point it to `mail.example.com`; the hostname should resolve back to the same IP. |
| `example.com` | `TXT` (SPF) | `v=spf1 ip4:203.0.113.10 -all` if this is your only authorized sender. Merge it into your existing SPF record if you already have one; include `ip6:` for any IPv6 sending IP. |
| `_dmarc.example.com` | `TXT` (DMARC) | `v=DMARC1; p=none` is a starting point for a new policy. Keep any existing policy; consider adding `rua` with a monitored reporting mailbox and tightening the policy after verifying all legitimate senders. |

Use a real address such as `notifications@example.com` for both the SMTP envelope
sender and the visible `From` header. The configured envelope sender must be in
the exact `dkim-domain`, and the visible `From` domain should match it for DMARC
alignment. Use an existing inbound mail service for replies and bounces. You do
not need to point your domain's MX at the outbound host.

### 2. Generate an RSA signing key and publish its public key

Choose a selector such as `mail2026`. In a private directory outside the
repository, generate an **unencrypted RSA PEM private key** of at least 2048 bits.
The sender accepts PKCS#1 and PKCS#8 private keys; it cannot unlock a passphrase.
This key is not a TLS certificate.

```sh
umask 077
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out mail2026.pem
openssl pkey -in mail2026.pem -pubout -outform DER | openssl base64 -A
```

Publish one TXT record at `mail2026._domainkey.example.com` with the value
`v=DKIM1; k=rsa; p=<base64 output>`. Publish only the public key. If your DNS
provider requires chunks of at most 255 characters, use multiple quoted strings
within the **same TXT record**, with no added spaces in the key value. Keep the
private PEM readable only by the account running the sender. To rotate it,
publish a new selector before switching the sender to the new key; keep the old
public record available while previously sent mail may still be verified.

### 3. Configure and send

From the repository root, build the CLI with `make cli`. Replace the placeholder
addresses below, using a recipient mailbox you control for the first send:

```sh
./bin/send \
  -sender-uri 'direct://?helo=mail.example.com&from=notifications%40example.com&dkim-domain=example.com&dkim-selector=mail2026&dkim-key=/path/to/mail2026.pem&mta-sts-cache=/path/to/private/sts-cache' \
  -from 'notifications@example.com' \
  -to 'test@example.net' \
  -subject 'Direct delivery test' \
  -body 'Hello from the direct sender.'
```

The same URI works with `sender.NewSender`. Quote it on the command line and URL-encode
individual query values, especially paths with spaces and addresses containing `+`
(`%2B`). `mta-sts-cache` is optional; use a private, persistent directory writable
by the sender account. Without it, the cache lasts only for the lifetime of the
sender instance.

Before relying on delivery, check public DNS (for example, `dig -x 203.0.113.10`
and `dig TXT mail2026._domainkey.example.com`). Inspect the received message's
`Authentication-Results` for SPF, DKIM, and DMARC passes; SMTP acceptance is not
proof of inbox placement. The current signer can produce an invalid DKIM body
hash when the serialized message body contains leading spaces or tabs on a line,
so check representative messages as well as a simple test.

### TLS certificates and MTA-STS

- **Outbound only:** Do not create a client TLS certificate. The remote MX
  presents its server certificate. The direct sender always requires STARTTLS,
  TLS 1.2 or newer, and a trusted certificate matching the MX hostname. It never
  falls back to plaintext. Some MX hosts cannot meet these requirements even if
  they have no MTA-STS policy.
- **Recipient policy:** By default the sender looks up `_mta-sts.<recipient-domain>`
  and fetches the policy over HTTPS, so it needs DNS resolution and outbound TCP
  443 access as well as SMTP access. A valid cached policy still applies if
  discovery or fetch fails; without one, delivery proceeds under the sender's
  normal TLS requirements. An `enforce` policy additionally limits delivery to
  its listed MX hosts. The sender does not produce SMTP TLS reports.
  `mta-sts=false` disables policy lookups and MX filtering, not TLS verification.
- **Optional inbound policy for your own domain:** This is separate from direct
  sending. If you also receive mail, ensure every published inbound MX supports
  STARTTLS and has a publicly trusted certificate for its own hostname. Point
  `mta-sts.example.com` to your HTTPS service, obtain a publicly trusted server
  certificate for that name (for example, through your provider or an ACME CA),
  and configure automatic renewal for the HTTPS and MX certificates. Serve the
  policy below at `https://mta-sts.example.com/.well-known/mta-sts.txt` with
  HTTP `200`, `Content-Type: text/plain`, and no redirect. Then publish one TXT
  record at `_mta-sts.example.com` with `v=STSv1; id=20261130a`. List every
  actual inbound MX on its own `mx:` line. Start with `testing`, verify all MX
  hosts, then switch to `enforce` when ready. Update the TXT `id` after each
  policy change.

  ```text
  version: STSv1
  mode: testing
  mx: mx.example.com
  max_age: 86400
  ```

### Delivery limits

The direct sender tries MX hosts by preference and can make one short retry pass;
it has no durable queue. An error can mean some recipient domains already
accepted the message, so do not blindly resend to the entire recipient list. In
particular, losing the connection during SMTP `QUIT` can cause a retry even
though the server already accepted the message. Multiple recipients at one
recipient domain share a single SMTP transaction; a rejected recipient can
prevent delivery to the others in that transaction.

## See also

* https://github.com/aaronland/gomail