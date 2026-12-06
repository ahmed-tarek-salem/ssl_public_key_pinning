import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// A minimal HTTP CONNECT proxy for tests. It records every tunnel target.
class ConnectProxy {
  ConnectProxy._(this._server);

  final ServerSocket _server;
  final targets = <String>[];

  int get port => _server.port;

  static Future<ConnectProxy> start() async {
    final proxy = ConnectProxy._(
        await ServerSocket.bind(InternetAddress.loopbackIPv4, 0));
    proxy._server.listen(proxy._handle);
    return proxy;
  }

  void _handle(Socket client) {
    final buffered = <int>[];
    late final StreamSubscription<List<int>> sub;
    sub = client.listen((data) async {
      buffered.addAll(data);
      final head = latin1.decode(buffered);
      final headEnd = head.indexOf('\r\n\r\n');
      if (headEnd < 0) return;
      sub.pause();
      final requestLine = head.substring(0, head.indexOf('\r\n')).split(' ');
      if (requestLine.length < 2 || requestLine[0] != 'CONNECT') {
        client.destroy();
        return;
      }
      final target = requestLine[1];
      targets.add(target);
      final colon = target.lastIndexOf(':');
      final upstream = await Socket.connect(
          target.substring(0, colon), int.parse(target.substring(colon + 1)));
      client.add(latin1.encode('HTTP/1.1 200 Connection established\r\n\r\n'));
      final early = buffered.sublist(headEnd + 4);
      if (early.isNotEmpty) upstream.add(early);
      upstream.listen(client.add,
          onDone: client.destroy, onError: (Object _) => client.destroy());
      sub
        ..onData(upstream.add)
        ..onDone(upstream.destroy)
        ..resume();
    }, onError: (Object _) => client.destroy());
  }

  Future<void> close() => _server.close();
}
