import '../crypto/private_key_decryptor.dart';

/// Gagal membaca atau memakai file .ovpn.
class OvpnException implements Exception {
  OvpnException(this.message);
  final String message;
  @override
  String toString() => message;
}

/// Hasil membaca file .ovpn (format OpenVPN standar, juga ekspor Viscosity).
class OvpnInfo {
  OvpnInfo({
    required this.config,
    required this.displayName,
    required this.server,
    required this.needsUserPass,
    required this.keyIsEncrypted,
  });

  /// Isi konfigurasi (sudah dinormalisasi ke akhir baris `\n`).
  final String config;
  final String displayName;
  final String? server;

  /// Ada `auth-user-pass`: perlu username/password.
  final bool needsUserPass;

  /// Private key dilindungi passphrase.
  final bool keyIsEncrypted;
}

class OvpnProfileParser {
  /// Direktif yang argumennya file di disk. Di Android file pendamping tidak ikut
  /// terbaca, jadi isinya harus sudah disisipkan (inline) di dalam .ovpn.
  static const _fileDirectives = {
    'ca', 'cert', 'key', 'tls-auth', 'tls-crypt', 'tls-crypt-v2', 'pkcs12', 'dh',
    'crl-verify', 'secret', 'extra-certs',
  };

  static final _blockOpen = RegExp(r'^<([A-Za-z0-9-]+)>$');
  static final _viscosityName = RegExp(r'^\s*#\s*viscosity\s+name\s+(.+)$', caseSensitive: false);

  static OvpnInfo parse(String text, {required String fallbackName}) {
    if (text.startsWith('﻿')) text = text.substring(1);
    final normalized = text.replaceAll('\r\n', '\n').replaceAll('\r', '\n');
    final lines = normalized.split('\n');

    String? embeddedName;
    String? remoteHost;
    String? remotePort;
    String? remoteProto;
    String? defaultPort;
    String? defaultProto;
    var needsUserPass = false;
    var hasClient = false;
    var hasRemote = false;
    final blocks = <String, String>{};
    final problems = <String>[];

    for (var i = 0; i < lines.length; i++) {
      final raw = lines[i];
      final trimmed = raw.trim();
      if (trimmed.isEmpty) continue;

      final name = _viscosityName.firstMatch(raw);
      if (name != null) {
        embeddedName ??= name.group(1)!.trim();
        continue;
      }
      if (trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

      final open = _blockOpen.firstMatch(trimmed);
      if (open != null) {
        final tag = open.group(1)!.toLowerCase();
        final buffer = StringBuffer();
        var closed = false;
        for (i = i + 1; i < lines.length; i++) {
          if (lines[i].trim().toLowerCase() == '</$tag>') {
            closed = true;
            break;
          }
          buffer.writeln(lines[i]);
        }
        if (!closed) throw OvpnException('Blok <$tag> tidak ditutup dengan </$tag>.');
        blocks[tag] = buffer.toString();
        continue;
      }

      final tokens = tokenize(raw);
      if (tokens.isEmpty) continue;
      var directive = tokens.first.toLowerCase();
      if (directive.startsWith('--')) directive = directive.substring(2);
      final args = tokens.sublist(1);

      switch (directive) {
        case 'client':
        case 'tls-client':
          hasClient = true;
        case 'remote':
          hasRemote = true;
          if (remoteHost == null && args.isNotEmpty) {
            remoteHost = args[0];
            remotePort = args.length > 1 ? args[1] : null;
            remoteProto = args.length > 2 ? args[2] : null;
          }
        case 'port':
          defaultPort ??= args.isNotEmpty ? args[0] : null;
        case 'proto':
          defaultProto ??= args.isNotEmpty ? args[0] : null;
        case 'auth-user-pass':
          needsUserPass = true;
          if (args.isNotEmpty) {
            problems.add('Baris ${i + 1}: auth-user-pass merujuk file "${args[0]}". '
                'Hapus nama filenya; username dan password akan ditanyakan aplikasi.');
          }
        default:
          if (_fileDirectives.contains(directive) &&
              args.isNotEmpty &&
              args[0].toLowerCase() != '[inline]') {
            problems.add('Baris ${i + 1}: "$directive" merujuk file "${args[0]}". '
                'Di Android isi file itu harus disisipkan ke dalam .ovpn (blok <$directive>).');
          }
      }
    }

    if (!hasRemote) problems.add('Tidak ada baris "remote" (alamat server).');
    if (!hasClient) problems.add('Bukan konfigurasi client (tidak ada "client").');
    if (problems.isNotEmpty) throw OvpnException(problems.join('\n'));

    final key = blocks['key'];
    final server = remoteHost == null
        ? null
        : '$remoteHost:${remotePort ?? defaultPort ?? '1194'} (${remoteProto ?? defaultProto ?? 'udp'})';

    return OvpnInfo(
      config: lines.join('\n'),
      displayName: (embeddedName?.isNotEmpty ?? false) ? embeddedName! : fallbackName,
      server: server,
      needsUserPass: needsUserPass,
      keyIsEncrypted: key != null && PrivateKeyDecryptor.isEncrypted(key),
    );
  }

  /// Mengganti isi blok `<key>` dengan versi yang sudah didekripsi.
  /// Kunci didekripsi di aplikasi agar tidak bergantung pada cara engine meminta passphrase.
  static String withDecryptedKey(String config, String passphrase) {
    final pattern = RegExp(r'(<key>\s*\n)([\s\S]*?)(\n\s*</key>)', caseSensitive: false);
    final match = pattern.firstMatch(config);
    if (match == null) throw OvpnException('Blok <key> tidak ditemukan.');
    final decrypted = PrivateKeyDecryptor.decryptPem(match.group(2)!, passphrase);
    return config.replaceRange(match.start, match.end, '${match.group(1)}$decrypted${match.group(3)}');
  }

  /// Tokenisasi seperti OpenVPN: spasi memisahkan, tanda kutip mengelompokkan,
  /// backslash meng-escape, '#' atau ';' di awal token memulai komentar.
  static List<String> tokenize(String line) {
    final tokens = <String>[];
    final current = StringBuffer();
    var inToken = false;
    String? quote;

    for (var i = 0; i < line.length; i++) {
      final c = line[i];
      if (quote == '"') {
        if (c == r'\' && i + 1 < line.length) {
          current.write(line[++i]);
        } else if (c == '"') {
          quote = null;
        } else {
          current.write(c);
        }
      } else if (quote == "'") {
        if (c == "'") {
          quote = null;
        } else {
          current.write(c);
        }
      } else if (c.trim().isEmpty) {
        if (inToken) {
          tokens.add(current.toString());
          current.clear();
          inToken = false;
        }
      } else if (!inToken && (c == '#' || c == ';')) {
        break;
      } else if (c == '"' || c == "'") {
        quote = c;
        inToken = true;
      } else if (c == r'\' && i + 1 < line.length) {
        current.write(line[++i]);
        inToken = true;
      } else {
        current.write(c);
        inToken = true;
      }
    }
    if (inToken) tokens.add(current.toString());
    return tokens;
  }
}
