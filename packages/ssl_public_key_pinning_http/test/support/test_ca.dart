import 'dart:io';

/// Generates a fresh test CA, an unrelated second CA, and a CA-signed leaf
/// for `127.0.0.1` at test time (via the system `openssl`). Freshly generated because platform
/// verifiers (macOS SecTrust in particular) require server certs to have
/// short validity (≤398 days) and a `serverAuth` EKU - committing such a
/// fixture would create an expiry time-bomb in the repo.
class TestCa {
  TestCa._(this.dir);

  final Directory dir;

  String get caCertPath => '${dir.path}/ca.crt.pem';

  /// A second, unrelated CA that issues nothing.
  String get otherCaCertPath => '${dir.path}/other_ca.crt.pem';
  String get leafCertPath => '${dir.path}/leaf.crt.pem';

  /// The leaf followed by the CA certificate, as real servers send it.
  String get leafChainPath => '${dir.path}/leaf_chain.pem';
  String get leafKeyPath => '${dir.path}/leaf.key.pem';

  static Future<TestCa> generate() async {
    final dir = await Directory.systemTemp.createTemp('spki_test_ca');
    final d = dir.path;

    Future<void> ssl(List<String> args) async {
      final r = await Process.run('openssl', args);
      if (r.exitCode != 0) {
        throw StateError('openssl ${args.first} failed: ${r.stderr}');
      }
    }

    // No default extensions, so the CAs carry exactly these flags whatever
    // the system openssl.cnf says.
    await File('$d/req.cnf')
        .writeAsString('[req]\ndistinguished_name = dn\n[dn]\n');
    for (final (file, name) in [('ca', 'Test CA'), ('other_ca', 'Other CA')]) {
      await ssl([
        'req',
        '-x509',
        '-config',
        '$d/req.cnf',
        '-newkey',
        'rsa:2048',
        '-keyout',
        '$d/$file.key.pem',
        '-out',
        '$d/$file.crt.pem',
        '-days',
        '397',
        '-nodes',
        '-subj',
        '/CN=ssl_public_key_pinning $name',
        '-addext',
        'basicConstraints=critical,CA:TRUE',
        '-addext',
        'keyUsage=critical,keyCertSign,cRLSign',
      ]);
    }
    await ssl([
      'req',
      '-new',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      '$d/leaf.key.pem',
      '-out',
      '$d/leaf.csr',
      '-subj',
      '/CN=127.0.0.1',
    ]);
    await File('$d/leaf.ext').writeAsString('subjectAltName=IP:127.0.0.1\n'
        'extendedKeyUsage=serverAuth\n'
        'basicConstraints=CA:FALSE\n');
    await ssl([
      'x509',
      '-req',
      '-in',
      '$d/leaf.csr',
      '-CA',
      '$d/ca.crt.pem',
      '-CAkey',
      '$d/ca.key.pem',
      '-CAcreateserial',
      '-days',
      '397',
      '-out',
      '$d/leaf.crt.pem',
      '-extfile',
      '$d/leaf.ext',
    ]);
    await File('$d/leaf_chain.pem').writeAsString(
        File('$d/leaf.crt.pem').readAsStringSync() +
            File('$d/ca.crt.pem').readAsStringSync());
    return TestCa._(dir);
  }

  Future<void> cleanup() => dir.delete(recursive: true);
}
