import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:ssl_public_key_pinning/ssl_public_key_pinning.dart';
import 'package:test/test.dart';

import 'spki_extractor_test.dart' show fakeCert;

String pemOf(String name) =>
    File('test/fixtures/$name.crt.pem').readAsStringSync();
Uint8List derOf(String name) =>
    Uint8List.fromList(File('test/fixtures/$name.crt.der').readAsBytesSync());

Matcher argumentErrorContaining(Object text) => throwsA(isA<ArgumentError>()
    .having((e) => '${e.message}', 'message', contains(text)));

void main() {
  final pins =
      json.decode(File('test/fixtures/expected_pins.json').readAsStringSync())
          as Map<String, dynamic>;

  group('accepts', () {
    test('a v3 CA certificate (basicConstraints cA = TRUE)', () {
      final ca = CaCertificate.pem(pemOf('ca'));
      expect(ca.pin, pins['ca']);
      expect(ca.der, derOf('ca'));
    });

    test('another v3 CA, given as DER', () {
      expect(CaCertificate.der(derOf('rsa4096')).pin, pins['rsa4096']);
    });

    test('a self-signed v1 certificate (a legacy root)', () {
      expect(CaCertificate.pem(pemOf('v1_rsa2048')).pin, pins['v1_rsa2048']);
    });

    test('pem output parses back to the same certificate', () {
      final ca = CaCertificate.der(derOf('ca'));
      expect(CaCertificate.pem(ca.pem).der, ca.der);
    });
  });

  group('rejects', () {
    test('a server certificate (cA = FALSE) and points to pins', () {
      expect(
          () => CaCertificate.der(derOf('real_github')),
          throwsA(isA<ArgumentError>().having((e) => '${e.message}', 'message',
              allOf(contains('not a CA'), contains(pins['real_github'])))));
    });

    test('a self-signed v3 certificate without basicConstraints', () {
      expect(() => CaCertificate.pem(pemOf('localhost_rsa2048')),
          argumentErrorContaining('not a CA'));
    });

    test('an issued v3 certificate without basicConstraints', () {
      expect(() => CaCertificate.pem(pemOf('unpinned_ip')),
          argumentErrorContaining('not a CA'));
    });

    test('a v1 certificate that is not self-signed', () {
      expect(
          () =>
              CaCertificate.der(fakeCert(withVersion: false, issuerPadding: 1)),
          argumentErrorContaining('not a CA'));
    });

    test('two certificates in one PEM', () {
      expect(() => CaCertificate.pem(pemOf('ca') + pemOf('rsa4096')),
          argumentErrorContaining('exactly one'));
    });

    test('a PEM with no certificate', () {
      expect(() => CaCertificate.pem('hello'),
          argumentErrorContaining('exactly one'));
    });

    test('bytes that are not a certificate', () {
      expect(() => CaCertificate.der([1, 2, 3]),
          argumentErrorContaining('not a valid X.509 certificate'));
    });
  });
}
