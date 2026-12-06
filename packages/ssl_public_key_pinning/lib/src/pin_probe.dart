import 'dart:async';
import 'dart:io';

import 'spki_extractor.dart';

/// Connects to [host]:[port], completes the TLS handshake, and returns the
/// `sha256/<b64>` SPKI pin of the server's own certificate: the key the
/// server proved it holds. No request is sent, and the connection is closed
/// right away. This is a measurement, not a trust decision: any certificate
/// chain is read.
///
/// The probe goes through Dart's TLS stack, which matters for servers that
/// hold more than one certificate (RSA and ECDSA, for example) and choose
/// per connection: it reports the one a Dart app is shown.
///
/// Verify the result out-of-band (from the server configuration you
/// control): the network you measure from could itself be under attack.
Future<String> fetchPinOf(String host, int port,
    {Duration timeout = const Duration(seconds: 10)}) {
  ConnectionTask<SecureSocket>? task;
  Future<String> probe() async {
    task = await SecureSocket.startConnect(host, port,
        context: SecurityContext(withTrustedRoots: false),
        onBadCertificate: (_) => true);
    final socket = await task!.socket;
    try {
      final cert = socket.peerCertificate;
      if (cert == null) {
        throw const HandshakeException('could not read a certificate');
      }
      return spkiPinOf(cert.der);
    } finally {
      socket.destroy();
    }
  }

  // The timeout covers the host lookup, the connection and the handshake.
  return probe().timeout(timeout, onTimeout: () {
    task?.cancel();
    throw TimeoutException(
        'no certificate from $host:$port within $timeout', timeout);
  });
}
