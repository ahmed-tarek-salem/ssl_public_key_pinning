import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// A throwaway PKI generated with the system `openssl` for each test run:
///
///     root -+- intA -+- server certificate for 127.0.0.1 and localhost
///           |        +- server certificate for other.example only
///           +- intB (issues nothing)
///
/// plus a forgery: a certificate for 127.0.0.1 and localhost holding an
/// attacker's key, issued by an attacker-made CA that copies intA's name,
/// and served in front of the real, public intA certificate.
///
/// Generated per run, not committed: platform verifiers (macOS SecTrust in
/// particular) cap server certificate lifetimes, so a fixture would expire.
class TestPki {
  TestPki._(this.dir);

  final Directory dir;

  String _path(String file) => '${dir.path}/$file';

  /// PEM of `root`, `intA` or `intB`.
  String pem(String ca) => File(_path('$ca.pem')).readAsStringSync();

  /// Chain (server certificate + intA) and key for 127.0.0.1 and localhost.
  String get serverChainPath => _path('server_chain.pem');
  String get serverKeyPath => _path('server.key.pem');

  /// Chain and key of an intA-issued certificate for other.example only.
  String get otherNameChainPath => _path('other_chain.pem');
  String get otherNameKeyPath => _path('other.key.pem');

  /// The server certificate alone, without its intermediate.
  String get serverCertPath => _path('server.pem');

  /// The forged certificate followed by the real intA, and the attacker's
  /// key.
  String get forgedChainPath => _path('forged_chain.pem');
  String get forgedKeyPath => _path('forged.key.pem');

  /// DER of the 127.0.0.1/localhost server certificate.
  Uint8List get serverDer => _der('server.pem');

  /// DER of the other.example server certificate.
  Uint8List get otherNameDer => _der('other.pem');

  Uint8List _der(String file) {
    final body = File(_path(file))
        .readAsLinesSync()
        .where((line) => !line.startsWith('-----'))
        .join();
    return base64.decode(body);
  }

  static Future<TestPki> generate() async {
    final dir = await Directory.systemTemp.createTemp('test_pki');
    final d = dir.path;

    Future<void> ssl(List<String> args) async {
      final r = await Process.run('openssl', args, workingDirectory: d);
      if (r.exitCode != 0) {
        throw StateError('openssl ${args.first} failed: ${r.stderr}');
      }
    }

    // No default extensions: each certificate carries exactly the ones
    // given here, whatever the system openssl.cnf says.
    await File('$d/req.cnf')
        .writeAsString('[req]\ndistinguished_name = dn\n[dn]\n');
    await File('$d/ca.ext')
        .writeAsString('basicConstraints=critical,CA:TRUE,pathlen:0\n'
            'keyUsage=critical,keyCertSign,cRLSign\n');

    await ssl([
      'req',
      '-x509',
      '-config',
      'req.cnf',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      'root.key.pem',
      '-out',
      'root.pem',
      '-days',
      '3650',
      '-subj',
      '/CN=ssl_public_key_pinning Test Root',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign',
    ]);
    for (final name in ['intA', 'intB']) {
      await ssl([
        'req',
        '-new',
        '-config',
        'req.cnf',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-keyout',
        '$name.key.pem',
        '-out',
        '$name.csr',
        '-subj',
        '/CN=ssl_public_key_pinning Test $name',
      ]);
      await ssl([
        'x509',
        '-req',
        '-in',
        '$name.csr',
        '-CA',
        'root.pem',
        '-CAkey',
        'root.key.pem',
        '-CAcreateserial',
        '-days',
        '1825',
        '-out',
        '$name.pem',
        '-extfile',
        'ca.ext',
      ]);
    }

    Future<void> server(String name, String san) async {
      await File('$d/$name.ext').writeAsString('subjectAltName=$san\n'
          'extendedKeyUsage=serverAuth\n'
          'basicConstraints=CA:FALSE\n'
          'keyUsage=critical,digitalSignature,keyEncipherment\n');
      await ssl([
        'req',
        '-new',
        '-config',
        'req.cnf',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-keyout',
        '$name.key.pem',
        '-out',
        '$name.csr',
        '-subj',
        '/CN=$name',
      ]);
      await ssl([
        'x509',
        '-req',
        '-in',
        '$name.csr',
        '-CA',
        'intA.pem',
        '-CAkey',
        'intA.key.pem',
        '-CAcreateserial',
        '-days',
        '397',
        '-out',
        '$name.pem',
        '-extfile',
        '$name.ext',
      ]);
      await File('$d/${name}_chain.pem').writeAsString(
          File('$d/$name.pem').readAsStringSync() +
              File('$d/intA.pem').readAsStringSync());
    }

    await server('server', 'IP:127.0.0.1,DNS:localhost');
    await server('other', 'DNS:other.example');

    await ssl([
      'req',
      '-x509',
      '-config',
      'req.cnf',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      'fake_intA.key.pem',
      '-out',
      'fake_intA.pem',
      '-days',
      '30',
      '-subj',
      '/CN=ssl_public_key_pinning Test intA',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
    ]);
    await ssl([
      'req',
      '-new',
      '-config',
      'req.cnf',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      'forged.key.pem',
      '-out',
      'forged.csr',
      '-subj',
      '/CN=server',
    ]);
    await ssl([
      'x509',
      '-req',
      '-in',
      'forged.csr',
      '-CA',
      'fake_intA.pem',
      '-CAkey',
      'fake_intA.key.pem',
      '-CAcreateserial',
      '-days',
      '30',
      '-out',
      'forged.pem',
      '-extfile',
      'server.ext',
    ]);
    await File('$d/forged_chain.pem').writeAsString(
        File('$d/forged.pem').readAsStringSync() +
            File('$d/intA.pem').readAsStringSync());
    return TestPki._(dir);
  }

  Future<void> cleanup() => dir.delete(recursive: true);
}
