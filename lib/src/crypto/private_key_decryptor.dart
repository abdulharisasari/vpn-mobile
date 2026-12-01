import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Gagal mendekripsi private key.
class KeyDecryptException implements Exception {
  KeyDecryptException(this.message);
  final String message;
  @override
  String toString() => message;
}

/// Passphrase salah (atau data kunci rusak).
class WrongPassphraseException extends KeyDecryptException {
  WrongPassphraseException() : super('Passphrase private key salah.');
}

/// Mendekripsi private key PEM yang dilindungi passphrase, di dalam aplikasi.
///
/// Didukung:
/// * PKCS#8 `ENCRYPTED PRIVATE KEY` dengan PBES2 + PBKDF2 (HMAC-SHA1/SHA256)
///   dan cipher AES-128/192/256-CBC atau DES-EDE3-CBC. Ini format bawaan
///   OpenSSL/easy-rsa sekarang.
/// * Format lama OpenSSL (`Proc-Type: 4,ENCRYPTED` + `DEK-Info`) dengan
///   AES-128/192/256-CBC atau DES-EDE3-CBC.
///
/// Hasilnya PEM tanpa enkripsi dengan label yang sesuai (`PRIVATE KEY`,
/// `RSA PRIVATE KEY`, atau `EC PRIVATE KEY`).
class PrivateKeyDecryptor {
  static const _oidPbes2 = '1.2.840.113549.1.5.13';
  static const _oidPbkdf2 = '1.2.840.113549.1.5.12';
  static const _oidHmacSha1 = '1.2.840.113549.2.7';
  static const _oidHmacSha256 = '1.2.840.113549.2.9';

  static const _ciphersByOid = <String, _CipherSpec>{
    '2.16.840.1.101.3.4.1.2': _CipherSpec.aes(16),
    '2.16.840.1.101.3.4.1.22': _CipherSpec.aes(24),
    '2.16.840.1.101.3.4.1.42': _CipherSpec.aes(32),
    '1.2.840.113549.3.7': _CipherSpec.des3(),
  };

  static const _ciphersByName = <String, _CipherSpec>{
    'AES-128-CBC': _CipherSpec.aes(16),
    'AES-192-CBC': _CipherSpec.aes(24),
    'AES-256-CBC': _CipherSpec.aes(32),
    'DES-EDE3-CBC': _CipherSpec.des3(),
  };

  static final _pemBlock = RegExp(
    r'-----BEGIN ([A-Z0-9 ]+)-----\r?\n([\s\S]*?)-----END \1-----',
  );

  /// Apakah [pem] berisi private key yang terenkripsi.
  static bool isEncrypted(String pem) =>
      pem.contains('BEGIN ENCRYPTED PRIVATE KEY') ||
      pem.contains('Proc-Type: 4,ENCRYPTED');

  /// Mengembalikan PEM tanpa enkripsi. Melempar [WrongPassphraseException]
  /// bila passphrase salah, atau [KeyDecryptException] bila formatnya tidak didukung.
  static String decryptPem(String pem, String passphrase) {
    final match = _pemBlock.firstMatch(pem);
    if (match == null) {
      throw KeyDecryptException('Blok private key PEM tidak ditemukan.');
    }
    final label = match.group(1)!;
    final body = match.group(2)!;

    if (label == 'ENCRYPTED PRIVATE KEY') {
      final der = _decryptPkcs8(_base64Body(body), passphrase);
      return _toPem('PRIVATE KEY', der);
    }

    if (body.contains('Proc-Type: 4,ENCRYPTED')) {
      final der = _decryptLegacy(body, passphrase);
      return _toPem(label, der);
    }

    // Tidak terenkripsi: kembalikan apa adanya.
    return match.group(0)!;
  }

  // ---- PKCS#8 PBES2 ----

  static Uint8List _decryptPkcs8(Uint8List der, String passphrase) {
    try {
      final top = _Der.parse(der).children; // EncryptedPrivateKeyInfo
      final algorithm = top[0].children;
      if (algorithm[0].oid != _oidPbes2) {
        throw KeyDecryptException(
            'Skema enkripsi kunci ${algorithm[0].oid} belum didukung (hanya PBES2).');
      }
      final pbes2 = algorithm[1].children;
      final kdf = pbes2[0].children;
      final enc = pbes2[1].children;
      if (kdf[0].oid != _oidPbkdf2) {
        throw KeyDecryptException('Key derivation ${kdf[0].oid} belum didukung.');
      }

      final kdfParams = kdf[1].children;
      final salt = kdfParams[0].bytes;
      final iterations = kdfParams[1].integer;
      int? keyLength;
      var prfOid = _oidHmacSha1; // default PBKDF2 menurut RFC 8018
      for (final extra in kdfParams.skip(2)) {
        if (extra.tag == _Der.tagInteger) keyLength = extra.integer;
        if (extra.tag == _Der.tagSequence) prfOid = extra.children[0].oid;
      }

      final cipher = _ciphersByOid[enc[0].oid];
      if (cipher == null) {
        throw KeyDecryptException('Cipher kunci ${enc[0].oid} belum didukung.');
      }
      final iv = enc[1].bytes;
      final encrypted = top[1].bytes;

      final Digest digest = switch (prfOid) {
        _oidHmacSha256 => SHA256Digest(),
        _oidHmacSha1 => SHA1Digest(),
        _ => throw KeyDecryptException('PRF $prfOid belum didukung.'),
      };

      final derivator = PBKDF2KeyDerivator(HMac(digest, 64))
        ..init(Pbkdf2Parameters(salt, iterations, keyLength ?? cipher.keyLength));
      final key = derivator.process(Uint8List.fromList(utf8.encode(passphrase)));

      return _decryptAndCheck(cipher, key, iv, encrypted);
    } on KeyDecryptException {
      rethrow;
    } on RangeError {
      throw KeyDecryptException('Struktur private key terenkripsi tidak valid.');
    } on StateError {
      throw KeyDecryptException('Struktur private key terenkripsi tidak valid.');
    }
  }

  // ---- Format lama OpenSSL ----

  static Uint8List _decryptLegacy(String body, String passphrase) {
    final dek = RegExp(r'DEK-Info:\s*([A-Z0-9-]+),([0-9A-Fa-f]+)').firstMatch(body);
    if (dek == null) throw KeyDecryptException('Header DEK-Info tidak ditemukan.');
    final cipher = _ciphersByName[dek.group(1)!];
    if (cipher == null) {
      throw KeyDecryptException('Cipher ${dek.group(1)} belum didukung.');
    }
    final iv = _hex(dek.group(2)!);

    // Isi base64 dimulai setelah baris kosong yang memisahkan header.
    final parts = body.split(RegExp(r'\r?\n\r?\n'));
    if (parts.length < 2) throw KeyDecryptException('Isi private key tidak ditemukan.');
    final encrypted = _base64Body(parts.sublist(1).join('\n'));

    // EVP_BytesToKey(MD5, salt = 8 byte pertama IV, 1 iterasi).
    final pass = utf8.encode(passphrase);
    final salt = iv.sublist(0, 8);
    final key = BytesBuilder();
    var previous = Uint8List(0);
    while (key.length < cipher.keyLength) {
      final md5 = MD5Digest();
      final input = Uint8List.fromList([...previous, ...pass, ...salt]);
      previous = md5.process(input);
      key.add(previous);
    }
    return _decryptAndCheck(
        cipher, Uint8List.fromList(key.toBytes().sublist(0, cipher.keyLength)), iv, encrypted);
  }

  // ---- Umum ----

  static Uint8List _decryptAndCheck(
      _CipherSpec spec, Uint8List key, Uint8List iv, Uint8List encrypted) {
    final cipher = PaddedBlockCipherImpl(PKCS7Padding(), CBCBlockCipher(spec.engine()))
      ..init(
        false,
        PaddedBlockCipherParameters<ParametersWithIV<KeyParameter>, Null>(
            ParametersWithIV(KeyParameter(key), iv), null),
      );

    Uint8List plain;
    try {
      plain = cipher.process(encrypted);
    } catch (_) {
      // Padding tidak valid hampir selalu berarti passphrase salah.
      throw WrongPassphraseException();
    }

    // Padding kadang kebetulan valid walau passphrase salah; pastikan hasilnya DER utuh.
    try {
      final parsed = _Der.parse(plain);
      if (parsed.tag != _Der.tagSequence) throw WrongPassphraseException();
    } on WrongPassphraseException {
      rethrow;
    } catch (_) {
      throw WrongPassphraseException();
    }
    return plain;
  }

  static Uint8List _base64Body(String body) {
    final cleaned = body
        .split(RegExp(r'\r?\n'))
        .where((l) => l.isNotEmpty && !l.contains(':'))
        .join();
    return base64.decode(cleaned);
  }

  static String _toPem(String label, Uint8List der) {
    final b64 = base64.encode(der);
    final lines = <String>[];
    for (var i = 0; i < b64.length; i += 64) {
      lines.add(b64.substring(i, i + 64 > b64.length ? b64.length : i + 64));
    }
    return '-----BEGIN $label-----\n${lines.join('\n')}\n-----END $label-----';
  }

  static Uint8List _hex(String hex) {
    final out = Uint8List(hex.length ~/ 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return out;
  }
}

class _CipherSpec {
  const _CipherSpec.aes(this.keyLength) : isAes = true;
  const _CipherSpec.des3()
      : keyLength = 24,
        isAes = false;

  final int keyLength;
  final bool isAes;

  BlockCipher engine() => isAes ? AESEngine() : DESedeEngine();
}

/// Pembaca DER minimal: cukup untuk struktur kunci PKCS#8.
class _Der {
  _Der(this.tag, this.bytes);

  static const tagInteger = 0x02;
  static const tagOid = 0x06;
  static const tagSequence = 0x30;

  final int tag;
  final Uint8List bytes;

  /// Mengurai satu elemen yang harus menempati seluruh [data].
  static _Der parse(Uint8List data) {
    final (element, end) = _read(data, 0);
    if (end != data.length) throw StateError('Data DER berlebih.');
    return element;
  }

  static (_Der, int) _read(Uint8List data, int offset) {
    final tag = data[offset];
    var pos = offset + 1;
    var length = data[pos++];
    if (length & 0x80 != 0) {
      final count = length & 0x7f;
      if (count == 0 || count > 4) throw StateError('Panjang DER tidak didukung.');
      length = 0;
      for (var i = 0; i < count; i++) {
        length = (length << 8) | data[pos++];
      }
    }
    if (pos + length > data.length) throw StateError('DER terpotong.');
    return (_Der(tag, Uint8List.sublistView(data, pos, pos + length)), pos + length);
  }

  List<_Der> get children {
    if (tag != tagSequence && tag != 0x31) throw StateError('Bukan SEQUENCE.');
    final list = <_Der>[];
    var pos = 0;
    while (pos < bytes.length) {
      final (element, end) = _read(bytes, pos);
      list.add(element);
      pos = end;
    }
    return list;
  }

  int get integer {
    if (tag != tagInteger) throw StateError('Bukan INTEGER.');
    var value = 0;
    for (final b in bytes) {
      value = (value << 8) | b;
    }
    return value;
  }

  String get oid {
    if (tag != tagOid) throw StateError('Bukan OBJECT IDENTIFIER.');
    final parts = <int>[bytes[0] ~/ 40, bytes[0] % 40];
    var value = 0;
    for (final b in bytes.skip(1)) {
      value = (value << 7) | (b & 0x7f);
      if (b & 0x80 == 0) {
        parts.add(value);
        value = 0;
      }
    }
    return parts.join('.');
  }
}
