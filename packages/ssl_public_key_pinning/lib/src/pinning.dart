import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'ca_certificate.dart';
import 'exceptions.dart';
import 'observer.dart';
import 'pin.dart';
import 'spki_extractor.dart';

/// The pinning policy: which hosts are pinned to which SPKI pins (`pins`)
/// or CA certificates (`pinnedCas`), and the fail-closed decision
/// procedure applied to their TLS connections.
///
/// Host matching is exact and case-insensitive, treats the absolute FQDN
/// form (`api.example.com.`) as the same host, and ignores the port (the
/// same pins apply to 443 and 8443 - OkHttp semantics). A host with no
/// pins is *rejected* by the pinned channel; routing bindings send such
/// hosts through a normal CA-validated client instead.
class PublicKeyPinning {
  PublicKeyPinning({
    Map<String, List<String>> pins = const {},
    Map<String, List<CaCertificate>> pinnedCas = const {},
    PinningObserver? observer,
  })  : _observer = observer,
        _pinsByHost = _byHost(pins, 'pins', _parsePins),
        _casByHost = _byHost(pinnedCas, 'pinnedCas', _checkCas) {
    if (_pinsByHost.isEmpty && _casByHost.isEmpty) {
      throw ArgumentError('no host is pinned: pass pins, pinnedCas, or both');
    }
    for (final host in _casByHost.keys) {
      if (_pinsByHost.containsKey(host)) {
        throw ArgumentError.value(host, 'pinnedCas',
            'host is also in pins; pin a host by key or by CA, not both');
      }
    }
  }

  static Map<String, V> _byHost<R, V>(
      Map<String, R> raw, String name, V Function(String host, R value) parse) {
    final byHost = <String, V>{};
    for (final entry in raw.entries) {
      final key = _hostKey(entry.key);
      if (byHost.containsKey(key)) {
        throw ArgumentError.value(
            entry.key, name, 'host "$key" is configured twice');
      }
      byHost[key] = parse(entry.key, entry.value);
    }
    return Map.unmodifiable(byHost);
  }

  // The trailing dot must be folded in: `api.example.com.` resolves to the
  // same server, so a lookup that missed it would route that spelling
  // around the pin check.
  static String _hostKey(String host) {
    final lower = host.toLowerCase();
    return lower.endsWith('.') ? lower.substring(0, lower.length - 1) : lower;
  }

  static List<PublicKeyPin> _parsePins(String host, List<String> raw) {
    if (raw.isEmpty) {
      throw ArgumentError.value(raw, 'pins', 'empty pin list for "$host"');
    }
    return List.unmodifiable(raw.map(PublicKeyPin.new));
  }

  static List<CaCertificate> _checkCas(String host, List<CaCertificate> raw) {
    if (raw.isEmpty) {
      throw ArgumentError.value(raw, 'pinnedCas', 'empty CA list for "$host"');
    }
    return List.unmodifiable(raw);
  }

  final Map<String, List<PublicKeyPin>> _pinsByHost;
  final Map<String, List<CaCertificate>> _casByHost;
  final PinningObserver? _observer;

  /// Most recent rejection per pinned host - bindings use this to enrich
  /// the generic [HandshakeException] into a [PublicKeyPinningException].
  final Map<String, PinningEvent> _lastRejection = {};

  /// Whether [host] is pinned, by key or by CA.
  bool isPinned(String host) {
    final key = _hostKey(host);
    return _pinsByHost.containsKey(key) || _casByHost.containsKey(key);
  }

  /// Whether [host] is pinned to CA certificates (`pinnedCas`).
  bool isCaPinned(String host) => _casByHost.containsKey(_hostKey(host));

  /// The most recent rejection event for [host], if any.
  PinningEvent? lastRejectionFor(String host) => _lastRejection[_hostKey(host)];

  /// Sync pin check on raw certificate DER. Fail-closed on every error path.
  bool checkDer(Uint8List der, String host, int port) {
    final key = _hostKey(host);
    final pins = _pinsByHost[key];
    if (pins == null) {
      _emitUnpinned(key, host, port);
      return false;
    }
    Uint8List spki;
    try {
      spki = extractSpkiDer(der);
    } on SpkiParseException catch (e) {
      _reject(
          key,
          PinningEvent(
            type: PinningEventType.parseFailure,
            host: host,
            port: port,
            message: e.message,
          ));
      return false;
    }
    final digest = sha256.convert(spki).bytes;
    for (final pin in pins) {
      if (pin.matchesDigest(digest)) {
        _lastRejection.remove(key);
        _emit(PinningEvent(
            type: PinningEventType.accepted, host: host, port: port));
        return true;
      }
    }
    _reject(
        key,
        PinningEvent(
          type: PinningEventType.pinMismatch,
          host: host,
          port: port,
          observedPin: 'sha256/${base64.encode(digest)}',
        ));
    return false;
  }

  /// Checks the server certificate [cert] against the key pins of [host].
  ///
  /// Pass the certificate the peer proved it holds:
  /// `SecureSocket.peerCertificate`, after the handshake. Do not use this as
  /// `HttpClient.badCertificateCallback`: dart:io hands that callback the
  /// certificate where chain verification stopped, which for a server that
  /// sends a chain is a CA certificate, not the server's own.
  bool checkCertificate(X509Certificate cert, String host, int port) =>
      checkDer(Uint8List.fromList(cert.der), host, port);

  /// An [HttpClient] for key-pinned hosts. It opens every TLS connection
  /// itself, lets the handshake prove which key the server holds, and
  /// compares that key with the host's pins before the connection is handed
  /// over, so no request byte is sent on a mismatch. Serves key-pinned
  /// hosts ONLY, over `https` and without a proxy; everything else fails
  /// closed.
  HttpClient createPinnedHttpClient() {
    final context = SecurityContext(withTrustedRoots: false);
    return HttpClient(context: context)
      // dart:io runs TLS itself only for a tunnel through a proxy, which
      // the connection factory below never opens. Reject if it ever does.
      ..badCertificateCallback = ((_, __, ___) => false)
      // Refusals are failed futures, not thrown errors: dart:io comes here
      // for redirects too, so the URL can be the server's choice.
      ..connectionFactory = (url, proxyHost, proxyPort) {
        final refusal = _refusalFor(url, viaProxy: proxyHost != null);
        if (refusal != null) {
          return Future.error(HandshakeException(refusal));
        }
        // Any chain is let through the handshake: trust comes from the key
        // comparison in _pinChecked, on the certificate whose private key
        // the server has just proved it holds.
        return SecureSocket.startConnect(_hostKey(url.host), url.port,
                context: context, onBadCertificate: (_) => true)
            .then((task) => ConnectionTask.fromSocket<Socket>(
                task.socket.then((socket) => _pinChecked(socket, url)),
                task.cancel));
      };
  }

  // Why the pinned client will not connect to [url], or null if it will.
  String? _refusalFor(Uri url, {required bool viaProxy}) {
    final key = _hostKey(url.host);
    // What a failure of this attempt means is decided by this attempt.
    _lastRejection.remove(key);
    if (url.scheme != 'https') {
      return 'a pinned client only speaks https, not ${url.scheme}';
    }
    if (!_pinsByHost.containsKey(key)) {
      _emitUnpinned(key, url.host, url.port);
      return 'no key pins for "${url.host}"';
    }
    if (viaProxy) {
      // Behind a proxy dart:io performs the TLS handshake itself and only
      // exposes badCertificateCallback, which does not see the server's
      // own certificate.
      const message = 'key pins cannot be checked through a proxy; connect '
          'directly or pin the CA with pinnedCas';
      _reject(
          key,
          PinningEvent(
            type: PinningEventType.proxyUnsupported,
            host: url.host,
            port: url.port,
            message: message,
          ));
      return message;
    }
    return null;
  }

  Socket _pinChecked(SecureSocket socket, Uri url) {
    final cert = socket.peerCertificate;
    if (cert != null && checkCertificate(cert, url.host, url.port)) {
      return socket;
    }
    if (cert == null) {
      _reject(
          _hostKey(url.host),
          PinningEvent(
            type: PinningEventType.parseFailure,
            host: url.host,
            port: url.port,
            message: 'the server presented no certificate',
          ));
    }
    socket.destroy();
    throw HandshakeException('pin verification failed for "${url.host}"');
  }

  void _emitUnpinned(String key, String host, int port) {
    // Only pinned hosts are tracked in _lastRejection, so it stays
    // bounded; an unpinned-host rejection has a deterministic reason.
    _emit(PinningEvent(
      type: PinningEventType.unpinnedHost,
      host: host,
      port: port,
      message: _casByHost.containsKey(key)
          ? 'host is pinned by CA; use createCaPinnedHttpClient(host) or '
              'a routing binding'
          : 'no pins configured for this host; the pinned client '
              'refuses unpinned hosts - use a routing binding or add pins',
    ));
  }

  /// An [HttpClient] for one CA-pinned [host]. Its only trust anchors are
  /// the host's pinned CA certificates, so the platform verifier checks the
  /// chain, the host name and the validity dates during the TLS handshake,
  /// and a certificate from any other CA is rejected before a request byte
  /// is sent. It refuses every other host and plain `http` before opening a
  /// socket. The routing bindings create these for you.
  HttpClient createCaPinnedHttpClient(String host) {
    final key = _hostKey(host);
    final cas = _casByHost[key];
    if (cas == null) {
      throw ArgumentError.value(host, 'host', 'not configured in pinnedCas');
    }
    final context = SecurityContext(withTrustedRoots: false);
    for (final ca in cas) {
      context.setTrustedCertificatesBytes(utf8.encode(ca.pem));
    }
    bool reject(X509Certificate cert, String host, int port) {
      _rejectCa(key, cert, host, port);
      return false;
    }

    return HttpClient(context: context)
      ..badCertificateCallback = reject
      // Refusals are failed futures, not thrown errors: dart:io comes here
      // for redirects too, so the URL can be the server's choice. No socket
      // is opened for them.
      ..connectionFactory = (url, proxyHost, proxyPort) {
        _lastRejection.remove(key);
        if (url.scheme != 'https') {
          return Future.error(HandshakeException(
              'a CA-pinned client only speaks https, not ${url.scheme}'));
        }
        if (_hostKey(url.host) != key) {
          return Future.error(HandshakeException(
              'this client is pinned for "$key" only, not "${url.host}"'));
        }
        if (proxyHost != null && proxyPort != null) {
          // dart:io tunnels through the proxy and runs TLS with this
          // client's context, so the CA pin still applies.
          return Socket.startConnect(proxyHost, proxyPort);
        }
        return SecureSocket.startConnect(key, url.port,
            context: context,
            onBadCertificate: (cert) => reject(cert, url.host, url.port));
      };
  }

  // dart:io passes the certificate where verification stopped: the server
  // certificate, or an intermediate whose issuer is not a pinned CA.
  void _rejectCa(String key, X509Certificate cert, String host, int port) {
    String? observedPin;
    try {
      observedPin = spkiPinOf(Uint8List.fromList(cert.der));
    } on SpkiParseException {
      observedPin = null;
    }
    final now = DateTime.now();
    final String message;
    if (now.isAfter(cert.endValidity)) {
      message = 'certificate "${cert.subject}" expired on '
          '${cert.endValidity.toUtc().toIso8601String()}';
    } else if (now.isBefore(cert.startValidity)) {
      message = 'certificate "${cert.subject}" is not valid before '
          '${cert.startValidity.toUtc().toIso8601String()}';
    } else {
      message = 'the chain does not reach a pinned CA for this host, or the '
          'certificate is issued for another name (stopped at '
          '"${cert.subject}")';
    }
    _reject(
        key,
        PinningEvent(
          type: PinningEventType.caMismatch,
          host: host,
          port: port,
          observedPin: observedPin,
          message: message,
        ));
  }

  void _reject(String key, PinningEvent event) {
    _lastRejection[key] = event;
    _emit(event);
  }

  void _emit(PinningEvent event) {
    try {
      _observer?.call(event);
    } catch (_) {
      // Observers must never break the handshake decision path.
    }
  }
}
