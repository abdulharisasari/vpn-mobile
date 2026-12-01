import 'package:flutter/material.dart';

import 'src/storage/profile_store.dart';
import 'src/ui/home_page.dart';
import 'src/vpn/vpn_controller.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final store = ProfileStore();
  final controller = VpnController(store);
  await controller.initialize();
  runApp(FreeVpnApp(store: store, controller: controller));
}

class FreeVpnApp extends StatelessWidget {
  const FreeVpnApp({super.key, required this.store, required this.controller});

  final ProfileStore store;
  final VpnController controller;

  @override
  Widget build(BuildContext context) {
    const seed = Color(0xFF2563EB);
    return MaterialApp(
      title: 'FreeVPN',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(colorSchemeSeed: seed, useMaterial3: true),
      darkTheme: ThemeData(colorSchemeSeed: seed, brightness: Brightness.dark, useMaterial3: true),
      home: HomePage(store: store, controller: controller),
    );
  }
}
