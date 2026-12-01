import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:haris_vpn/src/crypto/private_key_decryptor.dart';

// Fixture dibuat dengan OpenSSL (lihat test/fixtures/README.md). Kunci khusus test.
const passphrase = 'uji-passphrase';

String fixture(String name) => File('test/fixtures/$name').readAsStringSync();

/// Isi DER dari sebuah PEM (untuk membandingkan hasil, bukan teksnya).
List<int> derOf(String pem) {
  final body = pem
      .split(RegExp(r'\r?\n'))
      .where((l) => l.isNotEmpty && !l.startsWith('-----') && !l.contains(':'))
      .join();
  return base64.decode(body);
}

void main() {
  group('PKCS#8 PBES2', () {
    for (final (file, plain) in [
      // Sama dengan format kunci kantor: PBKDF2-HMAC-SHA256, 2048 iterasi, DES-EDE3-CBC.
      ('ec_pbes2_des3_sha256.pem', 'ec_plain_pkcs8.pem'),
      ('ec_pbes2_aes256_sha256.pem', 'ec_plain_pkcs8.pem'),
      ('ec_pbes2_aes128_sha1.pem', 'ec_plain_pkcs8.pem'),
      ('rsa_pbes2_des3_sha256.pem', 'rsa_plain_pkcs8.pem'),
    ]) {
      test(file, () {
        final encrypted = fixture(file);
        expect(PrivateKeyDecryptor.isEncrypted(encrypted), isTrue);

        final result = PrivateKeyDecryptor.decryptPem(encrypted, passphrase);
        expect(result, startsWith('-----BEGIN PRIVATE KEY-----'));
        expect(derOf(result), derOf(fixture(plain)));
      });
    }
  });

  group('format lama OpenSSL (Proc-Type)', () {
    test('EC AES-256-CBC', () {
      final result = PrivateKeyDecryptor.decryptPem(fixture('ec_legacy_aes256.pem'), passphrase);
      expect(result, startsWith('-----BEGIN EC PRIVATE KEY-----'));
      expect(derOf(result), derOf(fixture('ec_plain_sec1.pem')));
    });

    test('RSA DES-EDE3-CBC', () {
      final result = PrivateKeyDecryptor.decryptPem(fixture('rsa_legacy_des3.pem'), passphrase);
      expect(result, startsWith('-----BEGIN RSA PRIVATE KEY-----'));
      expect(derOf(result), derOf(fixture('rsa_plain_pkcs1.pem')));
    });
  });

  test('passphrase salah ditolak', () {
    for (final file in [
      'ec_pbes2_des3_sha256.pem',
      'ec_pbes2_aes256_sha256.pem',
      'ec_legacy_aes256.pem',
      'rsa_legacy_des3.pem',
    ]) {
      for (final wrong in ['', 'salah', 'uji-passphrasE', 'uji-passphrase ']) {
        expect(
          () => PrivateKeyDecryptor.decryptPem(fixture(file), wrong),
          throwsA(isA<WrongPassphraseException>()),
          reason: '$file / "$wrong"',
        );
      }
    }
  });

  test('kunci tanpa enkripsi dikembalikan apa adanya', () {
    final plain = fixture('ec_plain_pkcs8.pem');
    expect(PrivateKeyDecryptor.isEncrypted(plain), isFalse);
    expect(derOf(PrivateKeyDecryptor.decryptPem(plain, 'apa saja')), derOf(plain));
  });

  test('data rusak tidak membuat crash', () {
    expect(
      () => PrivateKeyDecryptor.decryptPem(
          '-----BEGIN ENCRYPTED PRIVATE KEY-----\nMAA=\n-----END ENCRYPTED PRIVATE KEY-----', passphrase),
      throwsA(isA<KeyDecryptException>()),
    );
    expect(() => PrivateKeyDecryptor.decryptPem('bukan pem', passphrase),
        throwsA(isA<KeyDecryptException>()));
  });
}
