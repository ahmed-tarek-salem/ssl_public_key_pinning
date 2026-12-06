import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:ssl_public_key_pinning/ssl_public_key_pinning.dart';
import 'package:test/test.dart';

void main() {
  final der = Uint8List.fromList(
      File('test/fixtures/localhost_rsa2048.crt.der').readAsBytesSync());
  final pins =
      json.decode(File('test/fixtures/expected_pins.json').readAsStringSync())
          as Map<String, dynamic>;
  final correctPin = pins['localhost_rsa2048'] as String;
  const wrongPin = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

  test('constructor rejects malformed pin at startup', () {
    expect(
        () => PublicKeyPinning(pins: {
              'a.com': ['garbage!'],
            }),
        throwsArgumentError);
  });

  test('constructor rejects empty pin list', () {
    expect(() => PublicKeyPinning(pins: {'a.com': []}), throwsArgumentError);
  });

  test('accepts matching pin, emits accepted event', () {
    final events = <PinningEvent>[];
    final p = PublicKeyPinning(pins: {
      'API.Example.com': [correctPin],
    }, observer: events.add);
    expect(p.checkDer(der, 'api.example.com', 443), isTrue);
    expect(events.single.type, PinningEventType.accepted);
  });

  test('backup pin semantics: any match accepts', () {
    final p = PublicKeyPinning(pins: {
      'a.com': [wrongPin, correctPin],
    });
    expect(p.checkDer(der, 'a.com', 443), isTrue);
  });

  test('mismatch rejects, event carries observed pin', () {
    final events = <PinningEvent>[];
    final p = PublicKeyPinning(pins: {
      'a.com': [wrongPin],
    }, observer: events.add);
    expect(p.checkDer(der, 'a.com', 443), isFalse);
    expect(events.single.type, PinningEventType.pinMismatch);
    expect(events.single.observedPin, correctPin);
    expect(p.lastRejectionFor('a.com')!.type, PinningEventType.pinMismatch);
  });

  test('unpinned host rejects fail-closed', () {
    final events = <PinningEvent>[];
    final p = PublicKeyPinning(pins: {
      'a.com': [correctPin],
    }, observer: events.add);
    expect(p.checkDer(der, 'other.com', 443), isFalse);
    expect(events.single.type, PinningEventType.unpinnedHost);
  });

  test('garbage DER rejects with parseFailure', () {
    final events = <PinningEvent>[];
    final p = PublicKeyPinning(pins: {
      'a.com': [correctPin],
    }, observer: events.add);
    expect(p.checkDer(Uint8List.fromList([1, 2, 3]), 'a.com', 443), isFalse);
    expect(events.single.type, PinningEventType.parseFailure);
  });

  test('observer exceptions are swallowed', () {
    final p = PublicKeyPinning(pins: {
      'a.com': [correctPin],
    }, observer: (_) => throw StateError('boom'));
    expect(p.checkDer(der, 'a.com', 443), isTrue);
  });

  test('isPinned is case-insensitive', () {
    final p = PublicKeyPinning(pins: {
      'A.com': [correctPin],
    });
    expect(p.isPinned('a.COM'), isTrue);
    expect(p.isPinned('b.com'), isFalse);
  });

  test('successful check clears lastRejectionFor', () {
    final p = PublicKeyPinning(pins: {
      'a.com': [correctPin],
    });
    expect(p.checkDer(Uint8List.fromList([1, 2, 3]), 'a.com', 443), isFalse);
    expect(p.lastRejectionFor('a.com'), isNotNull);
    expect(p.checkDer(der, 'a.com', 443), isTrue);
    expect(p.lastRejectionFor('a.com'), isNull);
  });

  test('createPinnedHttpClient returns configured client', () {
    final p = PublicKeyPinning(pins: {
      'a.com': [correctPin],
    });
    final c = p.createPinnedHttpClient();
    expect(c, isA<HttpClient>());
    c.close();
  });

  test('trailing-dot FQDN form is the same pinned host', () {
    final p = PublicKeyPinning(pins: {
      'a.com': [correctPin],
    });
    expect(p.isPinned('a.com.'), isTrue);
    expect(p.isPinned('A.COM.'), isTrue);
    expect(p.checkDer(der, 'a.com.', 443), isTrue);
  });

  test('pins configured with a trailing dot match the plain host', () {
    final p = PublicKeyPinning(pins: {
      'a.com.': [correctPin],
    });
    expect(p.isPinned('a.com'), isTrue);
    expect(p.checkDer(der, 'a.com', 443), isTrue);
  });

  test('rejection recorded under either host form is found by both', () {
    final p = PublicKeyPinning(pins: {
      'a.com': [wrongPin],
    });
    expect(p.checkDer(der, 'a.com.', 443), isFalse);
    expect(p.lastRejectionFor('a.com'), isNotNull);
    expect(p.lastRejectionFor('a.com.'), isNotNull);
  });

  test('a policy that pins nothing is rejected', () {
    expect(() => PublicKeyPinning(), throwsArgumentError);
    expect(
        () => PublicKeyPinning(pins: {}, pinnedCas: {}), throwsArgumentError);
  });

  group('pinnedCas configuration', () {
    final ca =
        CaCertificate.pem(File('test/fixtures/ca.crt.pem').readAsStringSync());

    test('pins is optional when pinnedCas is given', () {
      final p = PublicKeyPinning(pinnedCas: {
        'a.com': [ca],
      });
      expect(p.isPinned('a.com'), isTrue);
      expect(p.isCaPinned('A.com.'), isTrue);
    });

    test('a key-pinned host is not CA-pinned', () {
      final p = PublicKeyPinning(pins: {
        'a.com': [correctPin],
      });
      expect(p.isCaPinned('a.com'), isFalse);
    });

    test('a host cannot be pinned by key and by CA', () {
      expect(
          () => PublicKeyPinning(pins: {
                'A.com': [correctPin],
              }, pinnedCas: {
                'a.com.': [ca],
              }),
          throwsArgumentError);
    });

    test('an empty CA list is rejected', () {
      expect(() => PublicKeyPinning(pinnedCas: {'a.com': []}),
          throwsArgumentError);
    });

    test('the same host spelled twice is rejected', () {
      expect(
          () => PublicKeyPinning(pins: {
                'a.com': [correctPin],
                'A.COM.': [correctPin],
              }),
          throwsArgumentError);
      expect(
          () => PublicKeyPinning(pinnedCas: {
                'a.com': [ca],
                'a.com.': [ca],
              }),
          throwsArgumentError);
    });

    test('createCaPinnedHttpClient needs a CA-pinned host', () {
      final p = PublicKeyPinning(pins: {
        'a.com': [correctPin],
      });
      expect(() => p.createCaPinnedHttpClient('a.com'), throwsArgumentError);
      expect(() => p.createCaPinnedHttpClient('b.com'), throwsArgumentError);
    });

    test('the key-pinned channel sends CA-pinned hosts to their own client',
        () {
      final events = <PinningEvent>[];
      final p = PublicKeyPinning(pinnedCas: {
        'a.com': [ca],
      }, observer: events.add);
      expect(p.checkDer(der, 'a.com', 443), isFalse);
      expect(events.single.type, PinningEventType.unpinnedHost);
      expect(events.single.message, contains('createCaPinnedHttpClient'));
    });
  });
}
