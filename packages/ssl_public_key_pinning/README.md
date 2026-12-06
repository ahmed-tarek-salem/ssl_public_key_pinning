# ssl_public_key_pinning

True **SPKI (public-key) TLS certificate pinning** for Dart & Flutter,
often called SSL pinning. Pin the server's key, or the CA that issues its
certificates. Integrates with any HTTP client, fail-closed, with backup
pins. Pure Dart: no platform channels, no native code, works on Android,
iOS, desktop, and server-side Dart.

## Why this package

- **Pin a key or a CA, in pure Dart.** Pin the server's public key, or pin
  the CA that issues its certificates when the key changes on every
  renewal. Both checks run on the real connection, before it carries a
  request: no platform channels, no native code, no extra probe connection,
  and the same code runs on Android, iOS, desktop, and server-side Dart
  3.4+.
- **Fail-closed before any byte is sent.** On a mismatch the connection is
  closed, so no headers, tokens, or body leave the app.
- **Drop-in for the client you already use.** A routing `HttpClientAdapter`
  for Dio and a routing `http.Client`: pinned hosts go through their pin
  check, every other host keeps normal CA validation.
- **Redirects cannot cross the pin boundary.** Every hop is re-routed, and
  credentials are dropped when a redirect changes host or scheme.
- **Small enough to audit.** A few hundred lines of DER walking, with pins
  checked against values computed by openssl.

**SPKI pinning** hashes the server's *public key* (`SubjectPublicKeyInfo`),
not the certificate. A renewed certificate that keeps the same key still
matches the pin; the pin only changes when the *key* changes, which you plan
for with a backup pin.

**Check your renewal setup before pinning.** Many setups generate a new key
on every renewal: certbot does by default (keep the key with `--reuse-key`),
and managed services such as AWS Certificate Manager always do. With those,
a pin on the server's key breaks at the next renewal. Pin only keys you
control. If you cannot keep the key, pin the CA instead (see
[Pinning a CA](#pinning-a-ca)).

Pins use the standard `sha256/<base64>` format, interchangeable with
OkHttp's `CertificatePinner` and TrustKit configurations.

## Quickstart

### With Dio - [`ssl_public_key_pinning_dio`](https://pub.dev/packages/ssl_public_key_pinning_dio)

```dart
final dio = Dio()
  ..httpClientAdapter = PublicKeyPinningAdapter(PublicKeyPinning(pins: {
    'api.example.com': [
      'sha256/AAAA...=', // current key
      'sha256/BBBB...=', // backup key (see Rotation below)
    ],
  }));
```

### With package:http - [`ssl_public_key_pinning_http`](https://pub.dev/packages/ssl_public_key_pinning_http)

```dart
final client = PublicKeyPinningClient(PublicKeyPinning(pins: {
  'api.example.com': ['sha256/AAAA...=', 'sha256/BBBB...='],
}));
```

### With raw dart:io (this package alone)

```dart
final pinning = PublicKeyPinning(pins: {
  'api.example.com': ['sha256/AAAA...=', 'sha256/BBBB...='],
});
final client = pinning.createPinnedHttpClient(); // pinned hosts ONLY
```

The bindings route per host: pinned hosts go through the pin check,
every other host goes through normal CA validation. The raw pinned
`HttpClient` serves pinned hosts only and rejects everything else
(fail-closed).

## Getting your pins

```bash
dart run ssl_public_key_pinning:pin api.example.com
```

or with openssl:

```bash
openssl s_client -connect api.example.com:443 -servername api.example.com </dev/null 2>/dev/null | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
```

**Verify pins out-of-band** - from the server configuration you control,
not just from the network, which could itself be under attack while you
measure.

**Pin every key the server can present.** A server can hold more than one
certificate (RSA and ECDSA, for example) and choose per connection based on
the client's TLS parameters. The bundled
`dart run ssl_public_key_pinning:pin` tool measures through the same TLS
stack Dart apps use, so it reports the one your app is shown; still, ask
your server operator for the full set of live public keys and pin them
all.

A key pin is the key of the server's **own** certificate, the first one in
its chain. The key of an intermediate or root is not a key pin: to pin a
CA, see [Pinning a CA](#pinning-a-ca).

## Rotation playbook

This assumes you control the server's key (see *Check your renewal setup*
above).

1. Always ship **at least two pins** per host: the current key and a
   backup key generated ahead of time and stored offline.
2. To rotate: activate the backup key on the server. Existing app versions
   keep working (the backup pin matches).
3. Ship the next app release with a new backup pin. Repeat.

A pin matches if **any** pin in the host's list matches - that is what
makes rotation possible without a forced update.

## Pinning a CA

When the server's key changes on every renewal (certbot's default, AWS
Certificate Manager), pin the CA that issues its certificates instead:

```dart
final pinning = PublicKeyPinning(
  pins: {'api.example.com': ['sha256/AAAA...=', 'sha256/BBBB...=']},
  pinnedCas: {
    'cdn.example.com': [
      CaCertificate.pem(issuingCaPem), // the CA that signs the certificate
      CaCertificate.pem(rootCaPem), // backup: CAs rotate their intermediates
    ],
  },
);
```

For a CA-pinned host these certificates are the only trust anchors of its
TLS connections. The platform verifier checks the chain up to one of them,
the host name, and the validity dates during the handshake, so a
certificate from any other CA, even one the device trusts, is rejected
before a request byte is sent.

- **Use the CA's own certificate**, intermediate or root: from the CA's
  website, or from the end of the `openssl s_client -showcerts` output. The
  first certificate in that output is the server's own. `CaCertificate`
  rejects it, because anchoring on a server certificate breaks at the next
  renewal; pin its key with `pins` instead.
- **Ship a backup**: a second intermediate of the same CA, or its root.
- **Pin the CA of every certificate the server can present.** A server
  with both an RSA and an ECDSA certificate may have them issued by
  different intermediates.
- **Mind the pinned CA's own expiry.** An expired pinned CA rejects every
  connection, so replace it in an app update before it expires, or keep the
  root as the backup (roots live much longer).
- A host is pinned by key (`pins`) or by CA (`pinnedCas`), not both.
- With raw `dart:io`, `pinning.createCaPinnedHttpClient(host)` serves that
  one host and refuses every other host and plain `http`. The bindings do
  this routing for you.

## Observability

```dart
PublicKeyPinning(
  pins: {...},
  observer: (event) => log.info('$event'),
)
```

Events: `accepted`, `pinMismatch` (includes the observed pin - handy
during setup), `caMismatch` (a CA-pinned host failed verification; the
message names the certificate where verification stopped), `unpinnedHost`,
`proxyUnsupported` (a key-pinned host was requested through a proxy),
`parseFailure`. CA-pinned hosts report rejections only: the platform
verifier accepts a valid chain without calling back. The library never
logs by itself, and observer exceptions can never affect the pinning
decision.

## Security model

**Defends against:** man-in-the-middle attackers presenting fraudulent
*CA-valid* certificates for your pinned hosts - a compromised or coerced
CA, or a rogue root installed on the device (corporate TLS interception).
The check completes before the connection carries a request: on mismatch,
**zero request bytes** (headers, tokens, body) ever leave the app. With a
key pin, an attacker needs the server's private key. With a CA pin, an
attacker needs a certificate for your host from that CA itself.

**How the checks work.** A key pin is compared with the key of the
certificate the server proved it holds in the TLS handshake, read from the
finished handshake and never from `badCertificateCallback` (dart:io hands
that callback the certificate where chain verification stopped, usually a
CA certificate rather than the server's own). A CA pin makes the pinned CA
the only trust anchor, so the platform verifier enforces it inside the
handshake.

**Does not defend against:** an attacker with code execution or
instrumentation on the device itself (Frida-class tooling defeats *any*
in-process pinning, including native implementations), or a compromised
server private key.

**Known limitations, by design:**

- **A key pin replaces CA validation.** The pin *is* the trust anchor: a
  key-pinned host is accepted purely by key match (an attacker would need
  the server's private key to complete the handshake), so expiry and host
  name are not checked for it. CA pins keep both checks.
- **Key pins need a direct connection.** Behind an HTTP proxy dart:io runs
  the TLS handshake itself and does not expose the server's certificate, so
  requests to key-pinned hosts fail closed there. CA pins work through
  proxies.
- **CA pins take the certificate, not a hash.** Dart's TLS callbacks expose
  only the server's own certificate, so a CA pin works by making the CA the
  trust anchor, which needs the certificate itself.
- **Per-host exact matching** (case-insensitive, port-agnostic). Wildcard
  patterns are on the roadmap.
- Unpinned hosts are only CA-validated when reached through the routing
  bindings (`ssl_public_key_pinning_dio` / `ssl_public_key_pinning_http`); the raw pinned
  client rejects them instead.

**Redirect safety:** the bindings follow redirects themselves and re-route
every hop, so a redirect can never carry a request across the pin boundary
unchecked; `Authorization`, `WWW-Authenticate` and cookie headers are
dropped when a redirect changes host or scheme, and only `http` and `https`
redirects are followed. A pinned host is never reached over plain `http`,
directly or by redirect: the bindings refuse it with the pinning error.

## Errors

A failed pin check surfaces as:

- Dio: `DioException` with type `badCertificate` and
  `error is PublicKeyPinningException`.
- http: `PublicKeyPinningException`.
- Raw `HttpClient`: `HandshakeException`; details arrive via the observer.

Malformed pins, certificates that are not CAs, a host configured twice, and
a policy that pins nothing throw `ArgumentError` at construction - bad
configuration fails at startup, not at first request.
