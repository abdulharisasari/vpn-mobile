import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:openvpn_flutter/openvpn_flutter.dart';

import '../ovpn/ovpn_profile.dart';
import '../storage/profile_store.dart';

/// Status sederhana untuk tampilan.
enum ConnectionPhase { disconnected, connecting, connected, disconnecting, error }

/// Membungkus engine OpenVPN (plugin openvpn_flutter) untuk UI.
class VpnController extends ChangeNotifier {
  VpnController(this._store);

  final ProfileStore _store;
  late final OpenVPN _engine = OpenVPN(
    onVpnStageChanged: (stage, raw) => _onStage(stage),
    onVpnStatusChanged: (status) => _onStatus(status),
  );
  StreamSubscription<VpnLog>? _logSubscription;

  VPNStage stage = VPNStage.disconnected;
  VpnStatus status = VpnStatus.empty();
  String? activeProfileId;
  String? lastError;
  final List<String> logs = [];

  /// Dipanggil saat server menolak login, agar UI bisa menghapus password tersimpan.
  void Function(String profileId)? onAuthFailed;

  ConnectionPhase get phase => switch (stage) {
        VPNStage.connected => ConnectionPhase.connected,
        VPNStage.disconnected || VPNStage.denied => ConnectionPhase.disconnected,
        VPNStage.disconnecting || VPNStage.exiting => ConnectionPhase.disconnecting,
        VPNStage.error || VPNStage.auth_failed => ConnectionPhase.error,
        _ => ConnectionPhase.connecting,
      };

  bool get isActive => phase == ConnectionPhase.connecting || phase == ConnectionPhase.connected;

  String get stageText => switch (stage) {
        VPNStage.connected => 'Tersambung',
        VPNStage.disconnected => 'Tidak tersambung',
        VPNStage.denied => 'Izin VPN ditolak',
        VPNStage.prepare => 'Menunggu izin VPN',
        VPNStage.vpn_generate_config => 'Menyiapkan konfigurasi',
        VPNStage.resolve => 'Mencari alamat server',
        VPNStage.tcp_connect || VPNStage.udp_connect || VPNStage.connecting => 'Menghubungi server',
        VPNStage.wait_connection => 'Menunggu respons server',
        VPNStage.authenticating || VPNStage.authentication => 'Autentikasi',
        VPNStage.auth_pending => 'Menunggu autentikasi tambahan',
        VPNStage.get_config => 'Mengambil konfigurasi server',
        VPNStage.assign_ip => 'Memasang alamat IP',
        VPNStage.add_routes => 'Menambahkan route',
        VPNStage.reconnect => 'Menyambung ulang',
        VPNStage.no_network => 'Tidak ada jaringan, menunggu',
        VPNStage.paused => 'Dijeda',
        VPNStage.disconnecting || VPNStage.exiting => 'Memutuskan',
        VPNStage.auth_failed => 'Login ditolak server',
        VPNStage.error => 'Gagal tersambung',
        VPNStage.unknown => 'Status tidak dikenal',
      };

  Future<void> initialize() async {
    _logSubscription = _engine.logStream.listen((log) => _appendLog(log.message));
    activeProfileId = await _store.activeProfileId();
    await _engine.initialize(
      showTrafficInNotification: true,
      lastStage: _onStage,
      lastStatus: _onStatus,
    );
  }

  /// Menyambungkan profil. [passphrase] wajib untuk kunci terenkripsi,
  /// [username]/[password] untuk profil dengan auth-user-pass.
  /// Melempar WrongPassphraseException bila passphrase salah (dicek sebelum menyambung).
  Future<void> connect(VpnProfile profile, {String? passphrase, String? username, String? password}) async {
    var config = await _store.loadConfig(profile.id);
    if (profile.keyIsEncrypted) {
      config = OvpnProfileParser.withDecryptedKey(config, passphrase ?? '');
    }

    lastError = null;
    logs.clear();
    activeProfileId = profile.id;
    await _store.setActiveProfileId(profile.id);
    stage = VPNStage.prepare;
    notifyListeners();

    try {
      final started = await _engine.connect(
        config,
        profile.name,
        username: username,
        password: password,
        // certIsRequired tidak diisi: plugin mendeteksi sendiri dari blok <cert>.
      );
      if (!started && stage == VPNStage.prepare) {
        stage = VPNStage.denied;
        notifyListeners();
      }
    } catch (e) {
      lastError = '$e';
      stage = VPNStage.error;
      notifyListeners();
      rethrow;
    }
  }

  Future<void> disconnect() => _engine.disconnect();

  void _onStage(VPNStage newStage) {
    final previous = stage;
    stage = newStage;
    if (newStage == VPNStage.error || newStage == VPNStage.auth_failed) {
      _engine.lastError().then((reason) {
        lastError = reason ?? lastError;
        notifyListeners();
      });
    }
    if (newStage == VPNStage.auth_failed && previous != VPNStage.auth_failed && activeProfileId != null) {
      onAuthFailed?.call(activeProfileId!);
    }
    notifyListeners();
  }

  void _onStatus(VpnStatus? newStatus) {
    status = newStatus ?? VpnStatus.empty();
    notifyListeners();
  }

  void _appendLog(String line) {
    logs.add(line);
    if (logs.length > 1000) logs.removeRange(0, logs.length - 1000);
    notifyListeners();
  }

  Future<void> reloadLogs() async {
    final history = await _engine.getLogs();
    logs
      ..clear()
      ..addAll(history.map((l) => l.message));
    notifyListeners();
  }

  @override
  void dispose() {
    _logSubscription?.cancel();
    _engine.dispose();
    super.dispose();
  }
}
