import 'dart:io';
import 'dart:typed_data';

import 'package:ssl_public_key_pinning/src/spki_extractor.dart';
import 'package:test/test.dart';

Uint8List fixture(String name) =>
    Uint8List.fromList(File('test/fixtures/$name.crt.der').readAsBytesSync());

void main() {
  test('v3 certificate: version 2, extensions start the tail', () {
    final f = readTbsFields(fixture('ca'));
    expect(f.version, 2);
    expect(f.tail.first, 0xa3);
  });

  test('v1 certificate: version 0 and an empty tail', () {
    final f = readTbsFields(fixture('v1_rsa2048'));
    expect(f.version, 0);
    expect(f.tail, isEmpty);
  });

  test('self-signed certificate: issuer bytes equal subject bytes', () {
    final f = readTbsFields(fixture('ca'));
    expect(f.issuer, f.subject);
  });

  test('issued certificate: issuer differs from subject', () {
    final f = readTbsFields(fixture('real_github'));
    expect(f.issuer, isNot(f.subject));
  });

  test('spki is what extractSpkiDer returns', () {
    for (final name in ['ca', 'v1_rsa2048', 'ec_p256', 'real_github']) {
      expect(readTbsFields(fixture(name)).spki, extractSpkiDer(fixture(name)),
          reason: name);
    }
  });
}
