// Pinned + routed requests through package:http.
import 'package:ssl_public_key_pinning_http/ssl_public_key_pinning_http.dart';

Future<void> main() async {
  const host = 'api.github.com';
  // Demo only: in production obtain pins out-of-band and ship them
  // statically, always with a backup pin for your next key.
  final pin = await fetchPinOf(host, 443);

  final client = PublicKeyPinningClient(PublicKeyPinning(
    pins: {
      host: [
        pin,
        // 'sha256/<your backup pin>',
      ],
    },
  ));

  // Pinned host: verified against the SPKI pin before any request is sent.
  final pinned = await client.get(Uri.https(host, '/zen'));
  print('pinned $host -> HTTP ${pinned.statusCode}: ${pinned.body}');

  // Unpinned host: routed through a normal CA-validated client.
  final unpinned = await client.get(Uri.https('example.com', '/'));
  print('unpinned example.com -> HTTP ${unpinned.statusCode}');

  client.close();
}
