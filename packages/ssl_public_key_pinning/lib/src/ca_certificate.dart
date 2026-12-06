import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'der.dart';
import 'exceptions.dart';
import 'spki_extractor.dart';

/// A CA certificate (intermediate or root) a host can be pinned to with
/// `PublicKeyPinning(pinnedCas: ...)`.
///
/// It is built from the certificate itself, not a hash, because a pinned CA
/// becomes the only trust anchor of the host's TLS connections. Anything
/// that is not a usable CA certificate throws [ArgumentError] here, at
/// startup. That includes a server certificate: anchoring on one would turn
/// the pin into certificate pinning that breaks at the next renewal.
class CaCertificate {
  /// Parses exactly one PEM `CERTIFICATE` block.
  factory CaCertificate.pem(String pem) {
    final blocks = _pemBlock.allMatches(pem).toList();
    if (blocks.length != 1) {
      throw ArgumentError.value(pem, 'pem',
          'expected exactly one CERTIFICATE block, found ${blocks.length}');
    }
    final Uint8List der;
    try {
      der = base64.decode(blocks.single.group(1)!.replaceAll(_whitespace, ''));
    } on FormatException {
      throw ArgumentError.value(
          pem, 'pem', 'the certificate body is not valid base64');
    }
    return CaCertificate.der(der);
  }

  /// Parses a DER-encoded certificate.
  factory CaCertificate.der(List<int> der) {
    final bytes = Uint8List.fromList(der);
    final String pin;
    final bool isCa;
    try {
      final fields = readTbsFields(bytes);
      pin = 'sha256/${base64.encode(sha256.convert(fields.spki).bytes)}';
      isCa = _isCa(fields);
    } on SpkiParseException catch (e) {
      throw ArgumentError('not a valid X.509 certificate: ${e.message}');
    }
    if (!isCa) {
      throw ArgumentError('not a CA certificate ($pin): basicConstraints does '
          'not mark it as a CA. To pin a server certificate, pin its key '
          "with `pins` instead: ['$pin']");
    }
    final ca = CaCertificate._(bytes.asUnmodifiableView(), pin);
    try {
      SecurityContext(withTrustedRoots: false)
          .setTrustedCertificatesBytes(utf8.encode(ca.pem));
    } on TlsException catch (e) {
      throw ArgumentError(
          'certificate rejected by the TLS library: ${e.message}');
    }
    return ca;
  }

  CaCertificate._(this.der, this.pin);

  /// The certificate's DER encoding.
  final Uint8List der;

  /// `sha256/<base64>` pin of the certificate's public key, for logs.
  final String pin;

  /// The certificate as a PEM block.
  String get pem {
    final b64 = base64.encode(der);
    final lines = [
      for (var i = 0; i < b64.length; i += 64)
        b64.substring(i, i + 64 > b64.length ? b64.length : i + 64),
    ];
    return '-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n'
        '-----END CERTIFICATE-----\n';
  }

  @override
  String toString() => 'CaCertificate($pin)';
}

final _pemBlock =
    RegExp(r'-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----');
final _whitespace = RegExp(r'\s');

const _tagBoolean = 0x01;
const _tagOctetString = 0x04;
const _tagOid = 0x06;
const _tagSequence = 0x30;

/// Context tag `[3]`: the TBSCertificate `extensions` field (v3 only).
const _tagExtensions = 0xa3;

/// Content bytes of OID 2.5.29.19, basicConstraints.
const _basicConstraintsOid = [0x55, 0x1d, 0x13];

bool _isCa(TbsFields f) {
  final version = f.version;
  if (version == null) return false;
  if (version < 2) {
    // v1 and v2 certificates cannot carry basicConstraints. Like OpenSSL,
    // accept them only when self-signed: a legacy root.
    return f.tail.isEmpty && _sameBytes(f.issuer, f.subject);
  }
  return _basicConstraintsSaysCa(f.tail);
}

// Extensions ::= SEQUENCE OF Extension
// Extension  ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE,
//                           extnValue OCTET STRING }
// BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
//                                 pathLenConstraint INTEGER OPTIONAL }
bool _basicConstraintsSaysCa(Uint8List tail) {
  var offset = 0;
  while (offset < tail.length) {
    final field = readTlv(tail, offset);
    offset = field.end;
    if (field.tag != _tagExtensions) continue; // [1]/[2] unique IDs
    final extensions = readTlv(tail, field.contentStart);
    if (extensions.tag != _tagSequence || extensions.end != field.end) {
      throw SpkiParseException('malformed extensions');
    }
    var pos = extensions.contentStart;
    while (pos < extensions.end) {
      final extension = readTlv(tail, pos);
      pos = extension.end;
      if (extension.tag != _tagSequence || extension.end > extensions.end) {
        throw SpkiParseException('malformed extension');
      }
      final oid = readTlv(tail, extension.contentStart);
      if (oid.tag != _tagOid ||
          !_sameBytes(Uint8List.sublistView(tail, oid.contentStart, oid.end),
              _basicConstraintsOid)) {
        continue;
      }
      var value = readTlv(tail, oid.end);
      if (value.tag == _tagBoolean) value = readTlv(tail, value.end);
      if (value.tag != _tagOctetString || value.end != extension.end) {
        throw SpkiParseException('malformed basicConstraints');
      }
      final constraints = readTlv(tail, value.contentStart);
      if (constraints.tag != _tagSequence || constraints.end != value.end) {
        throw SpkiParseException('malformed basicConstraints');
      }
      if (constraints.contentLength == 0) return false; // cA DEFAULT FALSE
      final cA = readTlv(tail, constraints.contentStart);
      return cA.tag == _tagBoolean &&
          cA.contentLength == 1 &&
          tail[cA.contentStart] != 0;
    }
  }
  return false;
}

bool _sameBytes(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
