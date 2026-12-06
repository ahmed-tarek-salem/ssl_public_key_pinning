import 'dart:typed_data';

import 'exceptions.dart';

/// One DER TLV: tag, where its header and content start, and the content
/// length. Internal to this package.
class Tlv {
  Tlv(this.tag, this.headerStart, this.contentStart, this.contentLength);

  final int tag;
  final int headerStart;
  final int contentStart;
  final int contentLength;

  int get end => contentStart + contentLength;
}

/// Reads the TLV header at [offset]. Every malformed or out-of-bounds
/// encoding throws [SpkiParseException].
Tlv readTlv(Uint8List der, int offset) {
  if (offset < 0 || offset + 2 > der.length) {
    throw SpkiParseException('unexpected end of DER at offset $offset');
  }
  final tag = der[offset];
  var pos = offset + 1;
  final first = der[pos++];
  int length;
  if (first < 0x80) {
    length = first;
  } else if (first == 0x80) {
    throw SpkiParseException('indefinite length is illegal in DER');
  } else {
    final numBytes = first & 0x7f;
    if (numBytes > 4) {
      throw SpkiParseException('unsupported length-of-length $numBytes');
    }
    if (pos + numBytes > der.length) {
      throw SpkiParseException('truncated long-form length');
    }
    length = 0;
    for (var i = 0; i < numBytes; i++) {
      length = (length << 8) | der[pos++];
    }
  }
  if (pos + length > der.length) {
    throw SpkiParseException('TLV content overruns buffer');
  }
  return Tlv(tag, offset, pos, length);
}
