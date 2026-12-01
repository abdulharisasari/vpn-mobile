import 'dart:convert';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../crypto/private_key_decryptor.dart';
import '../ovpn/ovpn_profile.dart';
import '../storage/profile_store.dart';
import '../vpn/vpn_controller.dart';
import 'dialogs.dart';
import 'log_page.dart';

class HomePage extends StatefulWidget {
  const HomePage({super.key, required this.store, required this.controller});

  final ProfileStore store;
  final VpnController controller;

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  List<VpnProfile> _profiles = [];
  String? _selectedId;
  var _loading = true;
  var _busy = false;

  ProfileStore get _store => widget.store;
  VpnController get _vpn => widget.controller;

  VpnProfile? get _selected =>
      _profiles.where((p) => p.id == _selectedId).firstOrNull ?? _profiles.firstOrNull;

  @override
  void initState() {
    super.initState();
    _vpn.onAuthFailed = (id) async {
      await _store.setCredentials(id, null, null);
      _snack('Username atau password ditolak server. Password tersimpan dihapus.');
    };
    _reload();
  }

  Future<void> _reload() async {
    final profiles = await _store.loadAll();
    if (!mounted) return;
    setState(() {
      _profiles = profiles;
      _selectedId ??= _vpn.activeProfileId;
      _loading = false;
    });
  }

  void _snack(String text) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
  }

  // ---- Import ----

  Future<void> _import() async {
    final files = await FilePicker.pickFiles(dialogTitle: 'Pilih file .ovpn');
    if (files.isEmpty) return;
    final file = files.first;
    final extension = file.extension?.toLowerCase();
    if (extension != 'ovpn' && extension != 'conf') {
      _snack('Pilih file berakhiran .ovpn atau .conf');
      return;
    }

    try {
      final bytes = await file.readAsBytes();
      if (bytes.length > 1024 * 1024) throw OvpnException('File terlalu besar untuk profil OpenVPN.');
      final text = utf8.decode(bytes, allowMalformed: true);
      final fallback = file.name.replaceAll(RegExp(r'\.(ovpn|conf)$', caseSensitive: false), '');
      final info = OvpnProfileParser.parse(text, fallbackName: fallback);
      final profile = await _store.add(info);
      await _reload();
      setState(() => _selectedId = profile.id);
      _snack('Profil "${profile.name}" diimport.');
    } on OvpnException catch (e) {
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
          title: const Text('Profil tidak bisa diimport'),
          content: SingleChildScrollView(child: Text(e.message)),
          actions: [TextButton(onPressed: () => Navigator.pop(context), child: const Text('OK'))],
        ),
      );
    } catch (e) {
      _snack('Gagal membaca file: $e');
    }
  }

  // ---- Connect ----

  Future<void> _toggle() async {
    final profile = _selected;
    if (profile == null || _busy) return;

    if (_vpn.isActive || _vpn.phase == ConnectionPhase.disconnecting) {
      setState(() => _busy = true);
      await _vpn.disconnect();
      if (mounted) setState(() => _busy = false);
      return;
    }

    setState(() => _busy = true);
    try {
      String? passphrase;
      if (profile.keyIsEncrypted) {
        passphrase = await _obtainPassphrase(profile);
        if (passphrase == null) return;
      }

      String? username;
      String? password;
      if (profile.needsUserPass) {
        final creds = await _obtainCredentials(profile);
        if (creds == null) return;
        (username, password) = creds;
      }

      await _vpn.connect(profile, passphrase: passphrase, username: username, password: password);
    } on OvpnException catch (e) {
      _snack(e.message);
    } catch (e) {
      _snack('Tidak bisa menyambungkan: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  /// Passphrase tersimpan, atau ditanyakan. Selalu dicek dulu dengan mendekripsi kunci,
  /// jadi passphrase salah langsung ketahuan tanpa menunggu server.
  Future<String?> _obtainPassphrase(VpnProfile profile) async {
    final config = await _store.loadConfig(profile.id);
    var passphrase = await _store.keyPassphrase(profile.id);
    var remember = false;
    String? error;

    while (true) {
      if (passphrase == null) {
        if (!mounted) return null;
        final result = await askSecret(
          context,
          title: 'Passphrase private key',
          message: 'Private key di profil "${profile.name}" dilindungi passphrase. '
              'Ini bukan password Windows; biasanya diberikan admin VPN bersama file .ovpn.',
          askUsername: false,
          secretLabel: 'Passphrase',
          rememberLabel: 'Simpan passphrase',
          error: error,
        );
        if (result == null) return null;
        passphrase = result.secret;
        remember = result.remember;
      }

      try {
        OvpnProfileParser.withDecryptedKey(config, passphrase);
        if (remember) await _store.setKeyPassphrase(profile.id, passphrase);
        return passphrase;
      } on WrongPassphraseException {
        await _store.setKeyPassphrase(profile.id, null);
        passphrase = null;
        error = 'Passphrase salah. Coba lagi.';
      }
    }
  }

  Future<(String, String)?> _obtainCredentials(VpnProfile profile) async {
    final saved = await _store.credentials(profile.id);
    if (saved != null) return saved;
    if (!mounted) return null;
    final result = await askSecret(
      context,
      title: 'Login VPN',
      message: 'Masukkan username dan password untuk "${profile.name}".',
      askUsername: true,
      rememberLabel: 'Simpan username dan password',
    );
    if (result == null) return null;
    if (result.remember) await _store.setCredentials(profile.id, result.username, result.secret);
    return (result.username!, result.secret);
  }

  // ---- Profil ----

  Future<void> _delete(VpnProfile profile) async {
    if (_vpn.isActive && _vpn.activeProfileId == profile.id) {
      _snack('Putuskan koneksi dulu sebelum menghapus profil ini.');
      return;
    }
    final ok = await confirm(context,
        title: 'Hapus profil?',
        message: 'Profil "${profile.name}" beserta passphrase/password tersimpannya akan dihapus.',
        action: 'Hapus');
    if (!ok) return;
    await _store.delete(profile.id);
    if (_selectedId == profile.id) _selectedId = null;
    await _reload();
  }

  Future<void> _forgetSecrets(VpnProfile profile) async {
    await _store.clearSecrets(profile.id);
    _snack('Passphrase dan password tersimpan untuk "${profile.name}" dihapus.');
  }

  // ---- UI ----

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('FreeVPN'),
        actions: [
          IconButton(
            tooltip: 'Log koneksi',
            icon: const Icon(Icons.receipt_long),
            onPressed: () => Navigator.of(context)
                .push(MaterialPageRoute(builder: (_) => LogPage(controller: _vpn))),
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _import,
        icon: const Icon(Icons.file_open),
        label: const Text('Import .ovpn'),
      ),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : ListenableBuilder(
              listenable: _vpn,
              builder: (context, _) => ListView(
                padding: const EdgeInsets.fromLTRB(16, 8, 16, 96),
                children: [
                  if (_profiles.isEmpty) _emptyState(context) else _statusCard(context),
                  if (_profiles.isNotEmpty) ...[
                    const SizedBox(height: 24),
                    Text('Profil', style: Theme.of(context).textTheme.titleMedium),
                    const SizedBox(height: 8),
                    ..._profiles.map((p) => _profileTile(context, p)),
                  ],
                ],
              ),
            ),
    );
  }

  Widget _emptyState(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(top: 80),
      child: Column(
        children: [
          Icon(Icons.shield_outlined, size: 72, color: Theme.of(context).colorScheme.primary),
          const SizedBox(height: 16),
          Text('Belum ada profil', style: Theme.of(context).textTheme.titleLarge),
          const SizedBox(height: 8),
          const Text(
            'Ketuk "Import .ovpn" dan pilih file profil VPN yang diberikan admin.',
            textAlign: TextAlign.center,
          ),
        ],
      ),
    );
  }

  Color _phaseColor(BuildContext context, ConnectionPhase phase) => switch (phase) {
        ConnectionPhase.connected => const Color(0xFF169B5C),
        ConnectionPhase.error => Theme.of(context).colorScheme.error,
        ConnectionPhase.disconnected => const Color(0xFF8A929E),
        _ => const Color(0xFFE09A00),
      };

  Widget _statusCard(BuildContext context) {
    final profile = _selected!;
    final isThisActive = _vpn.activeProfileId == profile.id;
    final phase = isThisActive ? _vpn.phase : ConnectionPhase.disconnected;
    final color = _phaseColor(context, phase);
    final connected = phase == ConnectionPhase.connected;
    final active = isThisActive && (_vpn.isActive || phase == ConnectionPhase.disconnecting);
    final status = _vpn.status;
    final text = Theme.of(context).textTheme;

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          children: [
            Text(profile.name, style: text.titleLarge, textAlign: TextAlign.center),
            if (profile.server != null)
              Text(profile.server!, style: text.bodySmall, textAlign: TextAlign.center),
            const SizedBox(height: 24),
            SizedBox(
              width: 132,
              height: 132,
              child: ElevatedButton(
                onPressed: _busy && !active ? null : _toggle,
                style: ElevatedButton.styleFrom(
                  shape: const CircleBorder(),
                  backgroundColor: color,
                  foregroundColor: Colors.white,
                  elevation: 4,
                ),
                child: phase == ConnectionPhase.connecting || (_busy && !active)
                    ? const SizedBox(
                        width: 48, height: 48, child: CircularProgressIndicator(color: Colors.white, strokeWidth: 3))
                    : const Icon(Icons.power_settings_new, size: 56),
              ),
            ),
            const SizedBox(height: 16),
            Text(isThisActive ? _vpn.stageText : 'Tidak tersambung',
                style: text.titleMedium?.copyWith(color: color, fontWeight: FontWeight.w600)),
            Text(active ? 'Ketuk untuk memutuskan' : 'Ketuk untuk menyambungkan', style: text.bodySmall),
            if (isThisActive && phase == ConnectionPhase.error && _vpn.lastError != null) ...[
              const SizedBox(height: 8),
              Text(_vpn.lastError!, style: text.bodySmall, textAlign: TextAlign.center),
            ],
            if (connected) ...[
              const SizedBox(height: 20),
              const Divider(),
              const SizedBox(height: 8),
              Row(
                children: [
                  _stat(context, 'Durasi', status.duration ?? '-'),
                  _stat(context, 'Download', '${_formatBytes((status.speedIn ?? 0).toDouble())}/s'),
                  _stat(context, 'Upload', '${_formatBytes((status.speedOut ?? 0).toDouble())}/s'),
                ],
              ),
              const SizedBox(height: 12),
              Row(
                children: [
                  _stat(context, 'Diterima', _formatBytes(double.tryParse(status.byteIn ?? '') ?? 0)),
                  _stat(context, 'Dikirim', _formatBytes(double.tryParse(status.byteOut ?? '') ?? 0)),
                  const Expanded(child: SizedBox()),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _stat(BuildContext context, String label, String value) {
    final text = Theme.of(context).textTheme;
    return Expanded(
      child: Column(
        children: [
          Text(label, style: text.bodySmall),
          const SizedBox(height: 2),
          Text(value, style: text.titleSmall),
        ],
      ),
    );
  }

  Widget _profileTile(BuildContext context, VpnProfile profile) {
    final selected = profile.id == _selected?.id;
    final isActive = _vpn.activeProfileId == profile.id;
    final phase = isActive ? _vpn.phase : ConnectionPhase.disconnected;
    return Card(
      color: selected ? Theme.of(context).colorScheme.secondaryContainer : null,
      child: ListTile(
        leading: Icon(Icons.circle, size: 14, color: _phaseColor(context, phase)),
        title: Text(profile.name),
        subtitle: Text([
          if (profile.server != null) profile.server!,
          if (profile.keyIsEncrypted) 'kunci ber-passphrase',
          if (profile.needsUserPass) 'login username/password',
        ].join(' · ')),
        onTap: _vpn.isActive && !isActive
            ? () => _snack('Putuskan koneksi aktif dulu untuk berganti profil.')
            : () => setState(() => _selectedId = profile.id),
        trailing: PopupMenuButton<String>(
          onSelected: (value) => switch (value) {
            'forget' => _forgetSecrets(profile),
            'delete' => _delete(profile),
            _ => null,
          },
          itemBuilder: (context) => const [
            PopupMenuItem(value: 'forget', child: Text('Lupakan passphrase/password')),
            PopupMenuItem(value: 'delete', child: Text('Hapus profil')),
          ],
        ),
      ),
    );
  }

  static String _formatBytes(double bytes) {
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = 0;
    while (bytes >= 1024 && i < units.length - 1) {
      bytes /= 1024;
      i++;
    }
    return i == 0 ? '${bytes.toStringAsFixed(0)} ${units[i]}' : '${bytes.toStringAsFixed(1)} ${units[i]}';
  }
}

