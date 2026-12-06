import 'dart:convert';
import 'dart:io';

import 'package:ssl_public_key_pinning/ssl_public_key_pinning.dart';
import 'package:test/test.dart';

import 'support/connect_proxy.dart';
import 'support/test_pki.dart';
import 'support/tls_harness.dart';

// Key pins against servers that send a chain, as real servers do. dart:io
// hands badCertificateCallback the certificate where chain verification
// stopped, usually a CA certificate, so the key that must be checked is the
// one of the certificate the server proved it holds in the handshake.
void main() {
  late TestPki pki;
  late TlsTestServer server; // server certificate + intA
  late String leafPin;
  late String intermediatePin;

  setUpAll(() async {
    pki = await TestPki.generate();
    server = await TlsTestServer.start(
        certPemPath: pki.serverChainPath, keyPemPath: pki.serverKeyPath);
    leafPin = spkiPinOf(pki.serverDer);
    intermediatePin = CaCertificate.pem(pki.pem('intA')).pin;
  });

  tearDownAll(() async {
    await server.close();
    await pki.cleanup();
  });

  HttpClient clientWith(List<String> pins, {PinningObserver? observer}) =>
      PublicKeyPinning(pins: {'localhost': pins}, observer: observer)
          .createPinnedHttpClient();

  Future<String> get(HttpClient client, Uri url) async {
    final res = await (await client.getUrl(url)).close();
    return utf8.decodeStream(res);
  }

  test('the key of the server certificate is accepted', () async {
    final client = clientWith([leafPin]);
    expect(await get(client, server.uri('localhost', '/ok')), 'ok');
    client.close();
  });

  test('the key of a CA in the chain is not a key pin', () async {
    final events = <PinningEvent>[];
    final client = clientWith([intermediatePin], observer: events.add);
    final before = server.requestCount;
    await expectLater(get(client, server.uri('localhost', '/ok')),
        throwsA(isA<HandshakeException>()));
    await Future<void>.delayed(const Duration(milliseconds: 100));
    expect(server.requestCount, before, reason: 'no request may be sent');
    expect(events.single.type, PinningEventType.pinMismatch);
    expect(events.single.observedPin, leafPin);
    client.close(force: true);
  });

  test('fetchPinOf reports the key of the server certificate', () async {
    expect(await fetchPinOf('localhost', server.port), leafPin);
  });

  test('a certificate from the same CA for another name is rejected', () async {
    final other = await TlsTestServer.start(
        certPemPath: pki.otherNameChainPath, keyPemPath: pki.otherNameKeyPath);
    for (final pins in [
      [leafPin],
      [intermediatePin]
    ]) {
      final client = clientWith(pins);
      await expectLater(get(client, other.uri('localhost', '/ok')),
          throwsA(isA<HandshakeException>()),
          reason: '$pins');
      client.close(force: true);
    }
    expect(other.requestCount, 0);
    await other.close();
  });

  test('a forged certificate in front of the real CA certificate is rejected',
      () async {
    final forged = await TlsTestServer.start(
        certPemPath: pki.forgedChainPath, keyPemPath: pki.forgedKeyPath);
    for (final pins in [
      [leafPin],
      [intermediatePin]
    ]) {
      final client = clientWith(pins);
      await expectLater(get(client, forged.uri('localhost', '/ok')),
          throwsA(isA<HandshakeException>()),
          reason: '$pins');
      client.close(force: true);
    }
    expect(forged.requestCount, 0);
    await forged.close();
  });

  test('a key pin is the trust anchor: the name on the certificate is free',
      () async {
    final other = await TlsTestServer.start(
        certPemPath: pki.otherNameChainPath, keyPemPath: pki.otherNameKeyPath);
    final client = clientWith([spkiPinOf(pki.otherNameDer)]);
    expect(await get(client, other.uri('localhost', '/ok')), 'ok');
    client.close();
    await other.close();
  });

  test('the client refuses plain http', () async {
    final client = clientWith([leafPin]);
    await expectLater(
        get(client, Uri.parse('http://localhost:${server.port}/ok')),
        throwsA(isA<HandshakeException>()));
    client.close(force: true);
  });

  test(
      'a redirect the server sends to plain http or to an unpinned host '
      'fails as a handshake failure', () async {
    final plain = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    var plainRequests = 0;
    plain.listen((req) {
      plainRequests++;
      req.response.close();
    });
    for (final to in [
      'http://localhost:${plain.port}/ok',
      'https://127.0.0.1:${server.port}/ok',
    ]) {
      final client = clientWith([leafPin]);
      await expectLater(
          get(client,
              server.uri('localhost', '/redirect', {'code': '302', 'to': to})),
          throwsA(isA<HandshakeException>()),
          reason: to);
      client.close(force: true);
    }
    expect(plainRequests, 0);
    await plain.close(force: true);
  });

  test('a new connection attempt forgets the previous rejection', () async {
    final pinning = PublicKeyPinning(pins: {
      'localhost': [intermediatePin],
    });
    final client = pinning.createPinnedHttpClient();
    await expectLater(get(client, server.uri('localhost', '/ok')),
        throwsA(isA<HandshakeException>()));
    expect(pinning.lastRejectionFor('localhost'), isNotNull);

    final closed = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final closedPort = closed.port;
    await closed.close();
    await expectLater(
        get(client, Uri.parse('https://localhost:$closedPort/ok')),
        throwsA(isA<SocketException>()));
    expect(pinning.lastRejectionFor('localhost'), isNull,
        reason: 'that failure was not a pin rejection');
    client.close(force: true);
  });

  test('behind a proxy a key pin cannot be checked, so it fails closed',
      () async {
    final proxy = await ConnectProxy.start();
    final events = <PinningEvent>[];
    final client = clientWith([leafPin], observer: events.add)
      ..findProxy = (_) => 'PROXY 127.0.0.1:${proxy.port}';
    final before = server.requestCount;
    await expectLater(get(client, server.uri('localhost', '/ok')),
        throwsA(isA<HandshakeException>()));
    expect(server.requestCount, before);
    expect(proxy.targets, isEmpty, reason: 'the proxy is never contacted');
    expect(events.single.type, PinningEventType.proxyUnsupported);
    client.close(force: true);
    await proxy.close();
  });
}
