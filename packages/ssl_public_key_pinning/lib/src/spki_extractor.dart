import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'der.dart';
import 'exceptions.dart';

// --- DER in ten lines --------------------------------------------------
// DER encodes every value as a TLV: one Tag byte, a Length, then Content.
//   length byte < 0x80     -> that byte IS the content length (short form).
//   length byte 0x81..0x84 -> the next 1..4 bytes hold the length,
//                             big-endian (long form).
//   length byte == 0x80    -> "indefinite length": legal in BER, illegal
//                             in DER - always rejected here.
// A certificate is nested TLVs with a field order frozen by RFC 5280:
//   Certificate ::= SEQUENCE {
//     tbsCertificate ::= SEQUENCE {
//       [0] version (optional), serialNumber, signature, issuer,
//       validity, subject, subjectPublicKeyInfo, ...
//     },
//     signatureAlgorithm, signatureValue }
// So reaching the SPKI needs no X.509 parsing: enter two SEQUENCEs, skip
// the optional [0], skip five fields, and the next TLV is the SPKI.
// -----------------------------------------------------------------------

/// ASN.1 tag for SEQUENCE.
const _tagSequence = 0x30;

/// ASN.1 tag for INTEGER.
const _tagInteger = 0x02;

/// Context tag `[0]`: the optional TBSCertificate `version` field,
/// present in v2/v3 certificates and absent in v1.
const _tagVersion = 0xa0;

/// The TBSCertificate fields this package reads. Internal.
class TbsFields {
  TbsFields(this.version, this.issuer, this.subject, this.spki, this.tail);

  /// 0 for v1, 1 for v2, 2 for v3; null when the `[0]` field is malformed.
  final int? version;

  /// Complete DER (header + content) of the issuer and subject names.
  final Uint8List issuer;
  final Uint8List subject;

  /// Complete DER of the subjectPublicKeyInfo.
  final Uint8List spki;

  /// The TBSCertificate bytes after the SPKI: optional unique IDs and, in
  /// v3, the `[3]` extensions. Not validated here.
  final Uint8List tail;
}

/// Walks a certificate to its TBSCertificate fields. Any structural anomaly
/// up to and including the SPKI throws [SpkiParseException].
TbsFields readTbsFields(Uint8List certificateDer) {
  final cert = readTlv(certificateDer, 0);
  if (cert.tag != _tagSequence) {
    throw SpkiParseException('certificate is not a SEQUENCE');
  }
  final tbs = readTlv(certificateDer, cert.contentStart);
  if (tbs.tag != _tagSequence) {
    throw SpkiParseException('tbsCertificate is not a SEQUENCE');
  }
  int? version = 0;
  var next = readTlv(certificateDer, tbs.contentStart);
  if (next.tag == _tagVersion) {
    version = _versionOf(certificateDer, next);
    next = readTlv(certificateDer, next.end);
  }
  const expectedTags = [
    _tagInteger, // serialNumber
    _tagSequence, // signature (AlgorithmIdentifier)
    _tagSequence, // issuer
    _tagSequence, // validity
    _tagSequence, // subject
  ];
  final fields = <Tlv>[];
  for (final tag in expectedTags) {
    if (next.tag != tag) {
      throw SpkiParseException(
          'unexpected tag 0x${next.tag.toRadixString(16)} in TBSCertificate '
          '(expected 0x${tag.toRadixString(16)})');
    }
    if (next.end > tbs.end) {
      throw SpkiParseException('field overruns TBSCertificate');
    }
    fields.add(next);
    next = readTlv(certificateDer, next.end);
  }
  if (next.tag != _tagSequence) {
    throw SpkiParseException('subjectPublicKeyInfo is not a SEQUENCE');
  }
  if (next.end > tbs.end) {
    throw SpkiParseException('subjectPublicKeyInfo overruns TBSCertificate');
  }
  Uint8List view(Tlv t) =>
      Uint8List.sublistView(certificateDer, t.headerStart, t.end);
  return TbsFields(
    version,
    view(fields[2]),
    view(fields[4]),
    Uint8List.fromList(view(next)),
    Uint8List.sublistView(certificateDer, next.end, tbs.end),
  );
}

// The `[0]` field wraps an INTEGER. Read leniently: a malformed value
// yields null instead of throwing, so extractSpkiDer keeps its behavior.
int? _versionOf(Uint8List der, Tlv field) {
  try {
    final value = readTlv(der, field.contentStart);
    if (value.tag != _tagInteger ||
        value.contentLength != 1 ||
        value.end != field.end) {
      return null;
    }
    return der[value.contentStart];
  } on SpkiParseException {
    return null;
  }
}

/// Extracts the complete DER bytes (header + content) of the
/// `subjectPublicKeyInfo` field from an X.509 certificate.
///
/// This is a TLV *skipper*, not an X.509 parser: DER is deterministic and
/// RFC 5280 freezes the TBSCertificate field order, so only tag+length
/// headers are read and fields are skipped without interpreting their
/// contents. Any structural anomaly throws [SpkiParseException].
Uint8List extractSpkiDer(Uint8List certificateDer) =>
    readTbsFields(certificateDer).spki;

/// SHA-256 pin of the certificate's SPKI, formatted `sha256/<base64>`.
String spkiPinOf(Uint8List certificateDer) {
  final digest = sha256.convert(extractSpkiDer(certificateDer));
  return 'sha256/${base64.encode(digest.bytes)}';
}
