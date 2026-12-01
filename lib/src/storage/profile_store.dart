import 'dart:convert';
import 'dart:math';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import '../ovpn/ovpn_profile.dart';

/// Metadata profil VPN. Isi konfigurasi dan rahasia disimpan terpisah.
class VpnProfile {
  VpnProfile({
    required this.id,
    required this.name,
    required this.server,
    required this.needsUserPass,
    required this.keyIsEncrypted,
    required this.createdAt,
  });

  final String id;
  final String name;
  final String? server;
  final bool needsUserPass;
  final bool keyIsEncrypted;
  final DateTime createdAt;

  Map<String, Object?> toJson() => {
        'id': id,
        'name': name,
        'server': server,
        'needsUserPass': needsUserPass,
        'keyIsEncrypted': keyIsEncrypted,
        'createdAt': createdAt.toIso8601String(),
      };

  factory VpnProfile.fromJson(Map<String, Object?> json) => VpnProfile(
        id: json['id'] as String,
        name: json['name'] as String,
        server: json['server'] as String?,
        needsUserPass: json['needsUserPass'] as bool? ?? false,
        keyIsEncrypted: json['keyIsEncrypted'] as bool? ?? false,
        createdAt: DateTime.tryParse(json['createdAt'] as String? ?? '') ?? DateTime.now(),
      );
}

/// Menyimpan profil di Android Keystore lewat flutter_secure_storage.
/// File .ovpn berisi private key, jadi semuanya disimpan terenkripsi, bukan di SharedPreferences biasa.
class ProfileStore {
  ProfileStore([FlutterSecureStorage? storage]) : _storage = storage ?? const FlutterSecureStorage();

  final FlutterSecureStorage _storage;

  static const _indexKey = 'profiles';
  static const _activeKey = 'active_profile';
  static String _configKey(String id) => 'cfg_$id';
  static String _passphraseKey(String id) => 'keypass_$id';
  static String _userKey(String id) => 'user_$id';
  static String _passwordKey(String id) => 'pass_$id';

  Future<List<VpnProfile>> loadAll() async {
    final raw = await _storage.read(key: _indexKey);
    if (raw == null) return [];
    final list = (jsonDecode(raw) as List).cast<Map<String, Object?>>();
    return list.map(VpnProfile.fromJson).toList()
      ..sort((a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()));
  }

  Future<VpnProfile> add(OvpnInfo info) async {
    final profiles = await loadAll();
    final profile = VpnProfile(
      id: _newId(),
      name: _uniqueName(info.displayName, profiles.map((p) => p.name)),
      server: info.server,
      needsUserPass: info.needsUserPass,
      keyIsEncrypted: info.keyIsEncrypted,
      createdAt: DateTime.now(),
    );
    await _storage.write(key: _configKey(profile.id), value: info.config);
    await _saveIndex([...profiles, profile]);
    return profile;
  }

  Future<String> loadConfig(String id) async {
    final config = await _storage.read(key: _configKey(id));
    if (config == null) throw OvpnException('Konfigurasi profil tidak ditemukan. Import ulang file .ovpn.');
    return config;
  }

  Future<void> delete(String id) async {
    final profiles = await loadAll();
    await _saveIndex(profiles.where((p) => p.id != id).toList());
    await _storage.delete(key: _configKey(id));
    await clearSecrets(id);
    if (await activeProfileId() == id) await setActiveProfileId(null);
  }

  Future<String?> keyPassphrase(String id) => _storage.read(key: _passphraseKey(id));

  Future<void> setKeyPassphrase(String id, String? passphrase) => passphrase == null
      ? _storage.delete(key: _passphraseKey(id))
      : _storage.write(key: _passphraseKey(id), value: passphrase);

  Future<(String, String)?> credentials(String id) async {
    final user = await _storage.read(key: _userKey(id));
    final pass = await _storage.read(key: _passwordKey(id));
    return user == null || pass == null ? null : (user, pass);
  }

  Future<void> setCredentials(String id, String? username, String? password) async {
    if (username == null || password == null) {
      await _storage.delete(key: _userKey(id));
      await _storage.delete(key: _passwordKey(id));
    } else {
      await _storage.write(key: _userKey(id), value: username);
      await _storage.write(key: _passwordKey(id), value: password);
    }
  }

  Future<bool> hasSecrets(String id) async =>
      await keyPassphrase(id) != null || await credentials(id) != null;

  Future<void> clearSecrets(String id) async {
    await setKeyPassphrase(id, null);
    await setCredentials(id, null, null);
  }

  /// Profil yang terakhir disambungkan (untuk app yang dibuka ulang saat VPN aktif).
  Future<String?> activeProfileId() => _storage.read(key: _activeKey);

  Future<void> setActiveProfileId(String? id) =>
      id == null ? _storage.delete(key: _activeKey) : _storage.write(key: _activeKey, value: id);

  Future<void> _saveIndex(List<VpnProfile> profiles) =>
      _storage.write(key: _indexKey, value: jsonEncode(profiles.map((p) => p.toJson()).toList()));

  static String _newId() {
    final random = Random.secure();
    return List.generate(16, (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
  }

  static String _uniqueName(String name, Iterable<String> existing) {
    final taken = existing.map((e) => e.toLowerCase()).toSet();
    if (!taken.contains(name.toLowerCase())) return name;
    for (var i = 2;; i++) {
      final candidate = '$name ($i)';
      if (!taken.contains(candidate.toLowerCase())) return candidate;
    }
  }
}
