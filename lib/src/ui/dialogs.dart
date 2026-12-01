import 'package:flutter/material.dart';

class SecretResult {
  SecretResult({this.username, required this.secret, required this.remember});
  final String? username;
  final String secret;
  final bool remember;
}

/// Dialog passphrase private key atau username/password.
Future<SecretResult?> askSecret(
  BuildContext context, {
  required String title,
  required String message,
  required bool askUsername,
  String secretLabel = 'Password',
  String rememberLabel = 'Simpan',
  String? initialUsername,
  String? error,
}) {
  return showDialog<SecretResult>(
    context: context,
    barrierDismissible: false,
    builder: (context) => _SecretDialog(
      title: title,
      message: message,
      askUsername: askUsername,
      secretLabel: secretLabel,
      rememberLabel: rememberLabel,
      initialUsername: initialUsername,
      error: error,
    ),
  );
}

class _SecretDialog extends StatefulWidget {
  const _SecretDialog({
    required this.title,
    required this.message,
    required this.askUsername,
    required this.secretLabel,
    required this.rememberLabel,
    this.initialUsername,
    this.error,
  });

  final String title;
  final String message;
  final bool askUsername;
  final String secretLabel;
  final String rememberLabel;
  final String? initialUsername;
  final String? error;

  @override
  State<_SecretDialog> createState() => _SecretDialogState();
}

class _SecretDialogState extends State<_SecretDialog> {
  late final _username = TextEditingController(text: widget.initialUsername);
  final _secret = TextEditingController();
  var _remember = true;
  var _obscure = true;

  @override
  void dispose() {
    _username.dispose();
    _secret.dispose();
    super.dispose();
  }

  void _submit() {
    if (widget.askUsername && _username.text.trim().isEmpty) return;
    if (_secret.text.isEmpty) return;
    Navigator.of(context).pop(SecretResult(
      username: widget.askUsername ? _username.text.trim() : null,
      secret: _secret.text,
      remember: _remember,
    ));
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return AlertDialog(
      title: Text(widget.title),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(widget.message),
            if (widget.error != null) ...[
              const SizedBox(height: 12),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: scheme.errorContainer,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Text(widget.error!, style: TextStyle(color: scheme.onErrorContainer)),
              ),
            ],
            const SizedBox(height: 16),
            if (widget.askUsername) ...[
              TextField(
                controller: _username,
                autofocus: widget.initialUsername == null,
                autocorrect: false,
                textInputAction: TextInputAction.next,
                decoration: const InputDecoration(labelText: 'Username', border: OutlineInputBorder()),
              ),
              const SizedBox(height: 12),
            ],
            TextField(
              controller: _secret,
              autofocus: !widget.askUsername || widget.initialUsername != null,
              obscureText: _obscure,
              autocorrect: false,
              enableSuggestions: false,
              onSubmitted: (_) => _submit(),
              decoration: InputDecoration(
                labelText: widget.secretLabel,
                border: const OutlineInputBorder(),
                suffixIcon: IconButton(
                  tooltip: _obscure ? 'Tampilkan' : 'Sembunyikan',
                  icon: Icon(_obscure ? Icons.visibility : Icons.visibility_off),
                  onPressed: () => setState(() => _obscure = !_obscure),
                ),
              ),
            ),
            const SizedBox(height: 4),
            CheckboxListTile(
              value: _remember,
              onChanged: (v) => setState(() => _remember = v ?? false),
              title: Text(widget.rememberLabel),
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.leading,
            ),
          ],
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('Batal')),
        FilledButton(onPressed: _submit, child: const Text('Sambungkan')),
      ],
    );
  }
}

Future<bool> confirm(BuildContext context, {required String title, required String message, String action = 'Ya'}) async {
  final result = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(title),
      content: Text(message),
      actions: [
        TextButton(onPressed: () => Navigator.of(context).pop(false), child: const Text('Batal')),
        FilledButton(onPressed: () => Navigator.of(context).pop(true), child: Text(action)),
      ],
    ),
  );
  return result ?? false;
}
