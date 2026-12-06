# ssl_public_key_pinning (monorepo)

True **SPKI (public-key) TLS certificate pinning** for Dart & Flutter,
often called SSL pinning. Pin the server's key, or the CA that issues its
certificates. Integrates with any HTTP client, fail-closed, with backup
pins. Pure Dart: no platform channels, no native code, works on Android,
iOS, desktop, and server-side Dart.

| Package | What it is |
|---|---|
| [`packages/ssl_public_key_pinning`](packages/ssl_public_key_pinning) | Core: pin verification on the real TLS connection, pinned `HttpClient` factories, pin tooling |
| [`packages/ssl_public_key_pinning_dio`](packages/ssl_public_key_pinning_dio) | Dio binding: routing `HttpClientAdapter` |
| [`packages/ssl_public_key_pinning_http`](packages/ssl_public_key_pinning_http) | package:http binding: routing `Client` |

Start with the [core package README](packages/ssl_public_key_pinning/README.md) -
it carries the full pitch, quickstarts, rotation playbook, and security
model.

## Development

```bash
./tool/generate_fixtures.sh          # regenerate TLS test fixtures
cd packages/<pkg> && dart test       # per-package tests
```
