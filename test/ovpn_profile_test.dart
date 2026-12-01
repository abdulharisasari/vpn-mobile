import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:haris_vpn/src/crypto/private_key_decryptor.dart';
import 'package:haris_vpn/src/ovpn/ovpn_profile.dart';

String fixture(String name) => File('test/fixtures/$name').readAsStringSync();

/// Bentuknya sama dengan profil kantor (ekspor Viscosity), tapi kuncinya kunci test.
String officeStyleConfig(String keyPem) => '''
#viscosity name PROGRESS - HO
client
proto udp
explicit-exit-notify
remote vpn.example.com 1194
dev tun
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
cipher AES-128-GCM
tls-version-min 1.2
ignore-unknown-option block-outside-dns
setenv opt block-outside-dns # Prevent Windows 10 DNS leak
verb 3
<ca>
-----BEGIN CERTIFICATE-----
FAKECA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
FAKECERT
-----END CERTIFICATE-----
</cert>
<key>
$keyPem
</key>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
00112233
-----END OpenVPN Static key V1-----
</tls-crypt>
''';

void main() {
  test('membaca profil gaya kantor dengan kunci terenkripsi', () {
    final info = OvpnProfileParser.parse(
      officeStyleConfig(fixture('ec_pbes2_des3_sha256.pem').trim()).replaceAll('\n', '\r\n'),
      fallbackName: 'abdulh',
    );
    expect(info.displayName, 'PROGRESS - HO');
    expect(info.server, 'vpn.example.com:1194 (udp)');
    expect(info.needsUserPass, isFalse);
    expect(info.keyIsEncrypted, isTrue);
    expect(info.config, isNot(contains('\r')));
  });

  test('kunci didekripsi di config tanpa menyentuh bagian lain', () {
    final config = OvpnProfileParser.parse(
      officeStyleConfig(fixture('ec_pbes2_des3_sha256.pem').trim()),
      fallbackName: 'x',
    ).config;

    final decrypted = OvpnProfileParser.withDecryptedKey(config, 'uji-passphrase');
    expect(decrypted, contains('-----BEGIN PRIVATE KEY-----'));
    expect(decrypted, isNot(contains('ENCRYPTED')));
    expect(decrypted, contains('<tls-crypt>'));
    expect(decrypted, contains('remote vpn.example.com 1194'));

    // Hasilnya tetap profil yang valid dan kuncinya tidak lagi terenkripsi.
    final reparsed = OvpnProfileParser.parse(decrypted, fallbackName: 'x');
    expect(reparsed.keyIsEncrypted, isFalse);

    expect(() => OvpnProfileParser.withDecryptedKey(config, 'salah'),
        throwsA(isA<WrongPassphraseException>()));
  });

  test('nama cadangan dipakai bila tidak ada #viscosity name', () {
    final info = OvpnProfileParser.parse('client\nremote 1.2.3.4 443 tcp\nauth-user-pass\n',
        fallbackName: 'kantor');
    expect(info.displayName, 'kantor');
    expect(info.server, '1.2.3.4:443 (tcp)');
    expect(info.needsUserPass, isTrue);
    expect(info.keyIsEncrypted, isFalse);
  });

  test('rujukan file eksternal ditolak dengan pesan jelas', () {
    expect(
      () => OvpnProfileParser.parse('client\nremote x 1194\nca ca.crt\nauth-user-pass pass.txt\n',
          fallbackName: 'x'),
      throwsA(isA<OvpnException>()
          .having((e) => e.message, 'message', allOf(contains('ca.crt'), contains('pass.txt')))),
    );
  });

  test('bukan konfigurasi client ditolak', () {
    expect(() => OvpnProfileParser.parse('dev tun\n', fallbackName: 'x'),
        throwsA(isA<OvpnException>()));
    expect(() => OvpnProfileParser.parse('client\nremote x 1\n<ca>\nabc\n', fallbackName: 'x'),
        throwsA(isA<OvpnException>()));
  });

  test('tokenisasi mengikuti aturan OpenVPN', () {
    expect(OvpnProfileParser.tokenize('remote host 1194'), ['remote', 'host', '1194']);
    expect(OvpnProfileParser.tokenize('setenv opt block-outside-dns # komentar'),
        ['setenv', 'opt', 'block-outside-dns']);
    expect(OvpnProfileParser.tokenize('ca "my file.crt"'), ['ca', 'my file.crt']);
    expect(OvpnProfileParser.tokenize("ca 'a b'"), ['ca', 'a b']);
    expect(OvpnProfileParser.tokenize('echo a#b'), ['echo', 'a#b']);
  });
}
