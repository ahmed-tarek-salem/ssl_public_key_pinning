import 'dart:convert';
import 'dart:io';

import 'package:ssl_public_key_pinning/ssl_public_key_pinning.dart';
import 'package:test/test.dart';

import 'support/connect_proxy.dart';
import 'support/test_pki.dart';
import 'support/tls_harness.dart';

void main() {
  late TestPki pki;
  late TlsTestServer server; // server certificate + intA

  setUpAll(() async {
    pki = await TestPki.generate();
    server = await TlsTestServer.start(
        certPemPath: pki.serverChainPath, keyPemPath: pki.serverKeyPath);
  });

  tearDownAll(() async {
    await server.close();
    await pki.cleanup();
  });

  CaCertificate ca(String name) => CaCertificate.pem(pki.pem(name));

  HttpClient clientFor(String host, List<String> cas,
          {PinningObserver? observer}) =>
      PublicKeyPinning(pinnedCas: {
        host: [for (final name in cas) ca(name)],
      }, observer: observer)
          .createCaPinnedHttpClient(host);

  Future<String> get(HttpClient client, Uri url) async {
    final res = await (await client.getUrl(url)).close();
    return utf8.decodeStream(res);
  }

  test('pinned to the intermediate that issued the server certificate',
      () async {
    final client = clientFor('127.0.0.1', ['intA']);
    expect(await get(client, server.uri('127.0.0.1', '/ok')), 'ok');
    client.close();
  });

  test('backup CA: any CA in the list is enough', () async {
    final client = clientFor('127.0.0.1', ['intB', 'intA']);
    expect(await get(client, server.uri('127.0.0.1', '/ok')), 'ok');
    client.close();
  });

  test('pinned to the root', () async {
    final client = clientFor('127.0.0.1', ['root']);
    expect(await get(client, server.uri('127.0.0.1', '/ok')), 'ok');
    client.close();
  });

  test('another CA is rejected before any request byte, as caMismatch',
      () async {
    final events = <PinningEvent>[];
    final pinning = PublicKeyPinning(pinnedCas: {
      '127.0.0.1': [ca('intB')],
    }, observer: events.add);
    final client = pinning.createCaPinnedHttpClient('127.0.0.1');
    final before = server.requestCount;
    await expectLater(get(client, server.uri('127.0.0.1', '/ok')),
        throwsA(isA<HandshakeException>()));
    await Future<void>.delayed(const Duration(milliseconds: 100));
    expect(server.requestCount, before, reason: 'no request may be sent');
    expect(events.single.type, PinningEventType.caMismatch);
    // dart:io reports the certificate where verification stopped: the
    // server certificate or, as on Apple platforms here, intermediate A.
    expect(events.single.observedPin,
        isIn([spkiPinOf(pki.serverDer), ca('intA').pin]));
    expect(events.single.message, contains('does not reach a pinned CA'));
    expect(pinning.lastRejectionFor('127.0.0.1')!.type,
        PinningEventType.caMismatch);
    client.close(force: true);
  });

  test('a certificate from the pinned CA for another name is rejected',
      () async {
    final other = await TlsTestServer.start(
        certPemPath: pki.otherNameChainPath, keyPemPath: pki.otherNameKeyPath);
    final events = <PinningEvent>[];
    final client = clientFor('localhost', ['intA'], observer: events.add);
    await expectLater(get(client, other.uri('localhost', '/ok')),
        throwsA(isA<HandshakeException>()));
    expect(other.requestCount, 0);
    expect(events.single.type, PinningEventType.caMismatch);
    client.close(force: true);
    await other.close();
  });

  test('the client refuses other hosts, even ones its CA would accept',
      () async {
    // The server certificate covers 127.0.0.1 too and chains to intA.
    final client = clientFor('localhost', ['intA']);
    final before = server.requestCount;
    await expectLater(get(client, server.uri('127.0.0.1', '/ok')),
        throwsA(isA<HandshakeException>()));
    expect(server.requestCount, before);
    client.close(force: true);
  });

  test(
      'a redirect the server sends to another host fails as a handshake '
      'failure', () async {
    final client = clientFor('localhost', ['intA']);
    final to = server.uri('127.0.0.1', '/ok').toString();
    final before = server.requestCount;
    await expectLater(
        get(client,
            server.uri('localhost', '/redirect', {'code': '302', 'to': to})),
        throwsA(isA<HandshakeException>()));
    expect(server.requestCount, before + 1, reason: 'only the first hop');
    client.close(force: true);
  });

  test('the client refuses plain http', () async {
    final client = clientFor('127.0.0.1', ['intA']);
    await expectLater(
        get(client, Uri.parse('http://127.0.0.1:${server.port}/ok')),
        throwsA(isA<HandshakeException>()));
    client.close(force: true);
  });

  test('the trailing-dot form of the pinned host is served', () async {
    final client = clientFor('localhost', ['intA']);
    expect(await get(client, server.uri('localhost.', '/ok')), 'ok');
    client.close();
  });

  test('through an HTTP CONNECT proxy the CA pin still applies', () async {
    final proxy = await ConnectProxy.start();
    String viaProxy(Uri _) => 'PROXY 127.0.0.1:${proxy.port}';

    final good = clientFor('127.0.0.1', ['intA'])..findProxy = viaProxy;
    expect(await get(good, server.uri('127.0.0.1', '/ok')), 'ok');
    expect(proxy.targets, ['127.0.0.1:${server.port}']);

    final bad = clientFor('127.0.0.1', ['intB'])..findProxy = viaProxy;
    await expectLater(get(bad, server.uri('127.0.0.1', '/ok')),
        throwsA(isA<HandshakeException>()));

    good.close(force: true);
    bad.close(force: true);
    await proxy.close();
  });
}
