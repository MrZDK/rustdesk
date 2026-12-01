import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart' hide Dialog;
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';
import 'package:http/http.dart' as http;

enum _VerifyStatus { valid, invalid, unreachable }

class _VerifyResult {
  final _VerifyStatus status;
  final String username;
  final String role;
  final int expiresAt;
  final String error;

  const _VerifyResult({
    required this.status,
    this.username = '',
    this.role = 'user',
    this.expiresAt = 0,
    this.error = '',
  });
}

int _parseInt(dynamic val, [int fallback = 0]) {
  if (val is int) return val;
  if (val is num) return val.toInt();
  if (val is String) return int.tryParse(val) ?? fallback;
  return fallback;
}

String _normalizeRole(dynamic val) {
  final s = (val ?? '').toString().trim().toLowerCase();
  return s == 'admin' ? 'admin' : 'user';
}

class BzwAuthController extends GetxController {
  static BzwAuthController get to {
    if (!Get.isRegistered<BzwAuthController>()) {
      Get.put(BzwAuthController(), permanent: true);
    }
    return Get.find<BzwAuthController>();
  }

  final RxBool isLoggedIn = false.obs;
  final RxBool isChecking = false.obs;
  final RxBool isOfflineGrace = false.obs;
  final RxString username = ''.obs;
  final RxString role = 'user'.obs;
  final RxString token = ''.obs;

  int _expiresAt = 0;
  DateTime? _lastVerifyAt;
  int lastLoginEvicted = 0;

  bool _startupHandled = false;
  bool _dialogOpen = false;

  bool get isAdmin {
    final logged = isLoggedIn.value;
    final r = role.value;
    return logged && r == 'admin';
  }

  bool _hasValidLocalGrace(int expiresAtSec) {
    final nowSec = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    return expiresAtSec > nowSec;
  }

  Future<String> resolveAuthBaseUrl() async {
    if (kBzwAuthServerUrl.startsWith('http://') ||
        kBzwAuthServerUrl.startsWith('https://')) {
      return kBzwAuthServerUrl.endsWith('/')
          ? kBzwAuthServerUrl.substring(0, kBzwAuthServerUrl.length - 1)
          : kBzwAuthServerUrl;
    }
    try {
      final customServer =
          (await bind.mainGetOption(key: 'custom-rendezvous-server')).trim();
      if (customServer.isNotEmpty) {
        final host = customServer.contains(':')
            ? customServer.split(':').first
            : customServer;
        if (host.isNotEmpty) {
          return 'http://$host:$kBzwAuthDefaultPort';
        }
      }
    } catch (_) {}
    return '';
  }

  Future<void> _persistLocalSession({
    required String tok,
    required String user,
    required String userRole,
    required int expiresAtSec,
  }) async {
    try {
      await bind.setLocalFlutterOption(k: kOptionBzwAuthToken, v: tok);
      await bind.setLocalFlutterOption(k: kOptionBzwAuthUser, v: user);
      await bind.setLocalFlutterOption(k: kOptionBzwAuthRole, v: userRole);
      await bind.setLocalFlutterOption(
          k: kOptionBzwAuthExpires, v: expiresAtSec.toString());
    } catch (_) {}
  }

  Future<void> initAndPromptOnStartup(BuildContext context) async {
    if (_startupHandled || !isDesktop || desktopType != DesktopType.main) {
      return;
    }
    _startupHandled = true;

    final savedToken = bind.getLocalFlutterOption(k: kOptionBzwAuthToken).trim();
    final savedUser = bind.getLocalFlutterOption(k: kOptionBzwAuthUser).trim();
    final savedRole =
        _normalizeRole(bind.getLocalFlutterOption(k: kOptionBzwAuthRole));
    final savedExpires = int.tryParse(
            bind.getLocalFlutterOption(k: kOptionBzwAuthExpires).trim()) ??
        0;

    if (savedToken.isNotEmpty) {
      isChecking.value = true;
      final res =
          await _verifyToken(savedToken, timeout: const Duration(seconds: 5));
      isChecking.value = false;

      if (res.status == _VerifyStatus.valid) {
        final resolvedUser =
            res.username.isNotEmpty ? res.username : savedUser;
        final resolvedRole = _normalizeRole(res.role);
        final resolvedExpires = res.expiresAt > 0
            ? res.expiresAt
            : (savedExpires > 0
                ? savedExpires
                : (DateTime.now().millisecondsSinceEpoch ~/ 1000) +
                    7 * 24 * 3600);
        token.value = savedToken;
        username.value = resolvedUser;
        role.value = resolvedRole;
        _expiresAt = resolvedExpires;
        _lastVerifyAt = DateTime.now();
        isOfflineGrace.value = false;
        isLoggedIn.value = true;
        await _persistLocalSession(
          tok: savedToken,
          user: resolvedUser,
          userRole: resolvedRole,
          expiresAtSec: resolvedExpires,
        );
        return;
      } else if (res.status == _VerifyStatus.unreachable) {
        if (_hasValidLocalGrace(savedExpires)) {
          token.value = savedToken;
          username.value = savedUser;
          role.value = savedRole;
          _expiresAt = savedExpires;
          _lastVerifyAt = DateTime.now();
          isOfflineGrace.value = true;
          isLoggedIn.value = true;
          showToast('认证服务器暂不可达，已启用本地宽限模式');
          return;
        } else {
          await _clearLocalSession();
        }
      } else {
        await _clearLocalSession();
        if (res.error.isNotEmpty) {
          showToast(res.error);
        }
      }
    }

    isLoggedIn.value = false;
    if (context.mounted) {
      await showBzwLoginDialog(context);
    }
  }

  Future<void> refreshSessionInBackground() async {
    if (!isLoggedIn.value || token.value.isEmpty) return;
    final res =
        await _verifyToken(token.value, timeout: const Duration(seconds: 3));
    if (res.status == _VerifyStatus.valid) {
      final resolvedRole = _normalizeRole(res.role);
      final resolvedExpires = res.expiresAt > 0 ? res.expiresAt : _expiresAt;
      role.value = resolvedRole;
      _expiresAt = resolvedExpires;
      _lastVerifyAt = DateTime.now();
      isOfflineGrace.value = false;
      await _persistLocalSession(
        tok: token.value,
        user: username.value,
        userRole: resolvedRole,
        expiresAtSec: resolvedExpires,
      );
    } else if (res.status == _VerifyStatus.invalid) {
      await _clearLocalSession();
      showToast(res.error.isNotEmpty ? res.error : '登录已失效或已在其他设备登录，请重新登录');
    } else if (res.status == _VerifyStatus.unreachable) {
      if (_hasValidLocalGrace(_expiresAt)) {
        isOfflineGrace.value = true;
      } else {
        await _clearLocalSession();
      }
    }
  }

  Future<bool> ensureCanControl(BuildContext? context) async {
    if (!isLoggedIn.value || token.value.isEmpty) {
      showToast('请先登录账号后再发起远程控制');
      if (context != null && context.mounted) {
        showBzwLoginDialog(context);
      }
      return false;
    }

    final now = DateTime.now();
    if (_lastVerifyAt != null &&
        now.difference(_lastVerifyAt!) < const Duration(seconds: 20)) {
      return true;
    }

    final res =
        await _verifyToken(token.value, timeout: const Duration(seconds: 3));
    if (res.status == _VerifyStatus.valid) {
      final resolvedRole = _normalizeRole(res.role);
      final resolvedExpires = res.expiresAt > 0 ? res.expiresAt : _expiresAt;
      role.value = resolvedRole;
      _expiresAt = resolvedExpires;
      _lastVerifyAt = DateTime.now();
      isOfflineGrace.value = false;
      await _persistLocalSession(
        tok: token.value,
        user: res.username.isNotEmpty ? res.username : username.value,
        userRole: resolvedRole,
        expiresAtSec: resolvedExpires,
      );
      return true;
    } else if (res.status == _VerifyStatus.invalid) {
      await _clearLocalSession();
      showToast(res.error.isNotEmpty ? res.error : '登录已失效或已在其他设备登录，请重新登录');
      if (context != null && context.mounted) {
        showBzwLoginDialog(context);
      }
      return false;
    } else {
      // Server temporarily unreachable: allow local grace if token has not expired
      if (_hasValidLocalGrace(_expiresAt)) {
        isOfflineGrace.value = true;
        _lastVerifyAt = DateTime.now();
        return true;
      }
      await _clearLocalSession();
      showToast('本地登录凭证已过期，请连接网络后重新登录');
      if (context != null && context.mounted) {
        showBzwLoginDialog(context);
      }
      return false;
    }
  }

  Future<_VerifyResult> _verifyToken(
    String tok, {
    Duration timeout = const Duration(seconds: 5),
  }) async {
    final baseUrl = await resolveAuthBaseUrl();
    if (baseUrl.isEmpty) {
      return const _VerifyResult(status: _VerifyStatus.unreachable);
    }
    try {
      final resp = await http
          .post(
            Uri.parse('$baseUrl/api/verify'),
            headers: {
              'Content-Type': 'application/json',
              'Authorization': 'Bearer $tok',
            },
            body: jsonEncode({'token': tok}),
          )
          .timeout(timeout);

      Map<String, dynamic> data = {};
      try {
        final decoded = jsonDecode(resp.body);
        if (decoded is Map<String, dynamic>) {
          data = decoded;
        }
      } catch (_) {}

      if (resp.statusCode == 200 && data['ok'] == true) {
        return _VerifyResult(
          status: _VerifyStatus.valid,
          username: (data['username'] ?? '').toString(),
          role: _normalizeRole(data['role']),
          expiresAt: _parseInt(data['expires_at']),
        );
      }
      if (resp.statusCode == 401 || resp.statusCode == 403) {
        return _VerifyResult(
          status: _VerifyStatus.invalid,
          error: (data['error'] ?? '').toString(),
        );
      }
      return const _VerifyResult(status: _VerifyStatus.unreachable);
    } catch (_) {
      return const _VerifyResult(status: _VerifyStatus.unreachable);
    }
  }

  Future<String?> login(String user, String password) async {
    final u = user.trim();
    if (u.isEmpty || password.isEmpty) {
      return '请输入账号和密码';
    }
    final baseUrl = await resolveAuthBaseUrl();
    if (baseUrl.isEmpty) {
      return '未配置认证服务器地址，请先在网络设置中填写服务器 IP';
    }
    try {
      final resp = await http
          .post(
            Uri.parse('$baseUrl/api/login'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({'username': u, 'password': password}),
          )
          .timeout(const Duration(seconds: 8));
      Map<String, dynamic> data = {};
      try {
        final decoded = jsonDecode(resp.body);
        if (decoded is Map<String, dynamic>) {
          data = decoded;
        }
      } catch (_) {}

      if (resp.statusCode == 200 && data['ok'] == true) {
        final newToken = (data['token'] ?? '').toString();
        final respUser = (data['username'] ?? u).toString();
        final respRole = _normalizeRole(data['role']);
        final nowSec = DateTime.now().millisecondsSinceEpoch ~/ 1000;
        final respExpires =
            _parseInt(data['expires_at'], nowSec + 7 * 24 * 3600);
        lastLoginEvicted = _parseInt(data['evicted']);
        if (newToken.isEmpty) {
          return '服务器未返回有效登录凭证';
        }
        token.value = newToken;
        username.value = respUser;
        role.value = respRole;
        _expiresAt = respExpires;
        _lastVerifyAt = DateTime.now();
        isOfflineGrace.value = false;
        isLoggedIn.value = true;
        await _persistLocalSession(
          tok: newToken,
          user: respUser,
          userRole: respRole,
          expiresAtSec: respExpires,
        );
        return null;
      }
      final errMsg = (data['error'] ?? '').toString();
      return errMsg.isNotEmpty ? errMsg : '登录失败（HTTP ${resp.statusCode}）';
    } on TimeoutException {
      return '连接认证服务器超时，请检查网络或服务器 21114 端口';
    } catch (_) {
      return '无法连接认证服务器，请确认服务器认证服务已启动';
    }
  }

  Future<void> logout() async {
    final currentToken = token.value;
    await _clearLocalSession();
    if (currentToken.isNotEmpty) {
      try {
        final baseUrl = await resolveAuthBaseUrl();
        if (baseUrl.isNotEmpty) {
          await http
              .post(
                Uri.parse('$baseUrl/api/logout'),
                headers: {
                  'Content-Type': 'application/json',
                  'Authorization': 'Bearer $currentToken',
                },
                body: jsonEncode({'token': currentToken}),
              )
              .timeout(const Duration(seconds: 4));
        }
      } catch (_) {}
    }
  }

  Future<void> _clearLocalSession() async {
    token.value = '';
    username.value = '';
    role.value = 'user';
    _expiresAt = 0;
    _lastVerifyAt = null;
    isOfflineGrace.value = false;
    isLoggedIn.value = false;
    try {
      await bind.setLocalFlutterOption(k: kOptionBzwAuthToken, v: '');
      await bind.setLocalFlutterOption(k: kOptionBzwAuthUser, v: '');
      await bind.setLocalFlutterOption(k: kOptionBzwAuthRole, v: '');
      await bind.setLocalFlutterOption(k: kOptionBzwAuthExpires, v: '');
    } catch (_) {}
  }

  Future<void> showLoginDialog(BuildContext context) async {
    if (_dialogOpen) return;
    _dialogOpen = true;
    try {
      await showDialog<void>(
        context: context,
        barrierDismissible: true,
        barrierColor: Colors.black.withOpacity(0.35),
        builder: (ctx) => const _BzwLoginDialog(),
      );
    } finally {
      _dialogOpen = false;
    }
  }
}

Future<void> showBzwLoginDialog(BuildContext context) {
  return BzwAuthController.to.showLoginDialog(context);
}

class _BzwLoginDialog extends StatefulWidget {
  const _BzwLoginDialog();

  @override
  State<_BzwLoginDialog> createState() => _BzwLoginDialogState();
}

class _BzwLoginDialogState extends State<_BzwLoginDialog> {
  final _userController = TextEditingController();
  final _passController = TextEditingController();
  final _passFocus = FocusNode();
  bool _obscure = true;
  bool _loading = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    final savedUser = bind.getLocalFlutterOption(k: kOptionBzwAuthUser).trim();
    if (savedUser.isNotEmpty) {
      _userController.text = savedUser;
    }
  }

  @override
  void dispose() {
    _userController.dispose();
    _passController.dispose();
    _passFocus.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_loading) return;
    setState(() {
      _loading = true;
      _error = null;
    });
    final err = await BzwAuthController.to.login(
      _userController.text,
      _passController.text,
    );
    if (!mounted) return;
    if (err == null) {
      Navigator.of(context).pop();
      if (BzwAuthController.to.lastLoginEvicted > 0) {
        showToast('登录成功（已自动下线较早登录的设备）');
      } else {
        showToast('登录成功，已解锁远程控制');
      }
    } else {
      setState(() {
        _loading = false;
        _error = err;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final surface =
        isDark ? MyTheme.appleSurfaceDark : MyTheme.appleSurfaceLight;
    final hairline =
        isDark ? MyTheme.appleHairlineDark : MyTheme.appleHairlineLight;
    final accent = isDark ? MyTheme.accentDark : MyTheme.accent;
    final titleColor = Theme.of(context).textTheme.titleLarge?.color;
    final secondaryColor = Theme.of(context).textTheme.bodySmall?.color;

    return Dialog(
      backgroundColor: Colors.transparent,
      elevation: 0,
      child: Container(
        width: 390,
        padding: const EdgeInsets.fromLTRB(26, 26, 26, 22),
        decoration: BoxDecoration(
          color: surface,
          borderRadius: BorderRadius.circular(16),
          border: Border.all(color: hairline, width: 1),
          boxShadow: [
            BoxShadow(
              color: Colors.black.withOpacity(isDark ? 0.45 : 0.16),
              blurRadius: 28,
              offset: const Offset(0, 12),
            ),
          ],
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Center(
              child: Container(
                width: 56,
                height: 56,
                decoration: BoxDecoration(
                  color: isDark
                      ? const Color(0xFF1C1C1E)
                      : const Color(0xFFF5F5F7),
                  borderRadius: BorderRadius.circular(14),
                  border: Border.all(color: hairline, width: 1),
                ),
                child: Center(
                  child: ClipRRect(
                    borderRadius: BorderRadius.circular(10),
                    child: loadIcon(40),
                  ),
                ),
              ),
            ),
            const SizedBox(height: 14),
            Text(
              '登录 $kBrandAppName',
              textAlign: TextAlign.center,
              style: TextStyle(
                fontSize: 19,
                fontWeight: FontWeight.w600,
                letterSpacing: -0.3,
                color: titleColor,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              '登录成功后可使用远程控制功能\n未登录时仅支持作为被控端接受协助',
              textAlign: TextAlign.center,
              style: TextStyle(
                fontSize: 12.5,
                height: 1.45,
                color: secondaryColor,
              ),
            ),
            const SizedBox(height: 20),
            TextField(
              controller: _userController,
              autofocus: _userController.text.isEmpty,
              textInputAction: TextInputAction.next,
              onSubmitted: (_) => _passFocus.requestFocus(),
              decoration: InputDecoration(
                hintText: '请输入账号',
                prefixIcon: Icon(
                  Icons.person_outline_rounded,
                  size: 18,
                  color: secondaryColor,
                ),
                contentPadding:
                    const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _passController,
              focusNode: _passFocus,
              obscureText: _obscure,
              autofocus: _userController.text.isNotEmpty,
              textInputAction: TextInputAction.done,
              onSubmitted: (_) => _submit(),
              decoration: InputDecoration(
                hintText: '请输入密码',
                prefixIcon: Icon(
                  Icons.lock_outline_rounded,
                  size: 18,
                  color: secondaryColor,
                ),
                suffixIcon: InkWell(
                  borderRadius: BorderRadius.circular(8),
                  onTap: () => setState(() => _obscure = !_obscure),
                  child: Icon(
                    _obscure
                        ? Icons.visibility_off_outlined
                        : Icons.visibility_outlined,
                    size: 18,
                    color: secondaryColor,
                  ),
                ),
                contentPadding:
                    const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
              ),
            ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              Container(
                padding:
                    const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                decoration: BoxDecoration(
                  color: MyTheme.appleRed.withOpacity(isDark ? 0.18 : 0.09),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(
                    color: MyTheme.appleRed.withOpacity(0.35),
                    width: 0.8,
                  ),
                ),
                child: Row(
                  children: [
                    const Icon(Icons.error_outline_rounded,
                        size: 16, color: MyTheme.appleRed),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        _error!,
                        style: const TextStyle(
                          fontSize: 12,
                          color: MyTheme.appleRed,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
            const SizedBox(height: 18),
            SizedBox(
              height: 40,
              child: ElevatedButton(
                onPressed: _loading ? null : _submit,
                style: ElevatedButton.styleFrom(
                  elevation: 0,
                  backgroundColor: accent,
                  foregroundColor: Colors.white,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(10),
                  ),
                ),
                child: _loading
                    ? const SizedBox(
                        width: 18,
                        height: 18,
                        child: CircularProgressIndicator(
                          strokeWidth: 2,
                          valueColor:
                              AlwaysStoppedAnimation<Color>(Colors.white),
                        ),
                      )
                    : const Text(
                        '登录',
                        style: TextStyle(
                          fontSize: 14.5,
                          fontWeight: FontWeight.w500,
                        ),
                      ),
              ),
            ),
            const SizedBox(height: 8),
            SizedBox(
              height: 36,
              child: TextButton(
                onPressed: _loading ? null : () => Navigator.of(context).pop(),
                child: Text(
                  '暂不登录，仅使用被控模式',
                  style: TextStyle(
                    fontSize: 12.5,
                    color: secondaryColor,
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class BzwControlledOnlyView extends StatelessWidget {
  const BzwControlledOnlyView({Key? key}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final cardBg =
        isDark ? const Color(0xFF242426) : const Color(0xFFF5F5F7);
    final hairline =
        isDark ? MyTheme.appleHairlineDark : MyTheme.appleHairlineLight;
    final accent = isDark ? MyTheme.accentDark : MyTheme.accent;
    final titleColor = Theme.of(context).textTheme.titleLarge?.color;
    final secondaryColor = Theme.of(context).textTheme.bodySmall?.color;

    return Center(
      child: Container(
        constraints: const BoxConstraints(maxWidth: 420),
        margin: const EdgeInsets.all(24),
        padding: const EdgeInsets.fromLTRB(28, 30, 28, 28),
        decoration: BoxDecoration(
          color: cardBg,
          borderRadius: BorderRadius.circular(16),
          border: Border.all(color: hairline, width: 1),
        ),
        child: Obx(() {
          final checking = BzwAuthController.to.isChecking.value;
          return Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(
                width: 56,
                height: 56,
                decoration: BoxDecoration(
                  color: accent.withOpacity(isDark ? 0.2 : 0.1),
                  shape: BoxShape.circle,
                ),
                child: Center(
                  child: checking
                      ? SizedBox(
                          width: 24,
                          height: 24,
                          child: CircularProgressIndicator(
                            strokeWidth: 2.2,
                            valueColor: AlwaysStoppedAnimation<Color>(accent),
                          ),
                        )
                      : Icon(
                          Icons.lock_outline_rounded,
                          size: 26,
                          color: accent,
                        ),
                ),
              ),
              const SizedBox(height: 16),
              Text(
                checking ? '正在验证登录状态...' : '当前处于仅被控模式',
                style: TextStyle(
                  fontSize: 18,
                  fontWeight: FontWeight.w600,
                  letterSpacing: -0.3,
                  color: titleColor,
                ),
              ),
              const SizedBox(height: 8),
              Text(
                '您可以将左侧本机 ID 与一次性密码提供给他人进行远程协助。\n如需主动发起远程控制，请先登录账号。',
                textAlign: TextAlign.center,
                style: TextStyle(
                  fontSize: 13,
                  height: 1.5,
                  color: secondaryColor,
                ),
              ),
              const SizedBox(height: 22),
              SizedBox(
                height: 40,
                child: ElevatedButton.icon(
                  onPressed:
                      checking ? null : () => showBzwLoginDialog(context),
                  icon: const Icon(Icons.login_rounded, size: 17),
                  label: const Text(
                    '登录以解锁远程控制',
                    style: TextStyle(
                      fontSize: 14,
                      fontWeight: FontWeight.w500,
                    ),
                  ),
                  style: ElevatedButton.styleFrom(
                    elevation: 0,
                    backgroundColor: accent,
                    foregroundColor: Colors.white,
                    padding: const EdgeInsets.symmetric(horizontal: 22),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(10),
                    ),
                  ),
                ),
              ),
            ],
          );
        }),
      ),
    );
  }
}

class BzwAccountStatusCard extends StatelessWidget {
  const BzwAccountStatusCard({Key? key}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final surface =
        isDark ? MyTheme.appleSurfaceDark : MyTheme.appleSurfaceLight;
    final hairline =
        isDark ? MyTheme.appleHairlineDark : MyTheme.appleHairlineLight;
    final accent = isDark ? MyTheme.accentDark : MyTheme.accent;
    final titleColor = Theme.of(context).textTheme.titleSmall?.color;
    final secondaryColor = Theme.of(context).textTheme.bodySmall?.color;

    return Obx(() {
      final loggedIn = BzwAuthController.to.isLoggedIn.value;
      final user = BzwAuthController.to.username.value;
      final isAdmin = BzwAuthController.to.isAdmin;
      final grace = BzwAuthController.to.isOfflineGrace.value;
      return Container(
        margin: const EdgeInsets.fromLTRB(14, 8, 14, 14),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        decoration: BoxDecoration(
          color: surface,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: hairline, width: 1),
        ),
        child: Row(
          children: [
            Container(
              width: 8,
              height: 8,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: loggedIn
                    ? (grace ? MyTheme.appleOrange : MyTheme.appleGreen)
                    : MyTheme.darkGray,
              ),
            ),
            const SizedBox(width: 9),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Row(
                    children: [
                      Flexible(
                        child: Text(
                          loggedIn ? (user.isNotEmpty ? user : '已登录') : '未登录',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w600,
                            color: titleColor,
                          ),
                        ),
                      ),
                      if (loggedIn) ...[
                        const SizedBox(width: 6),
                        Container(
                          padding: const EdgeInsets.symmetric(
                              horizontal: 5, vertical: 1),
                          decoration: BoxDecoration(
                            color: isAdmin
                                ? accent.withOpacity(isDark ? 0.25 : 0.12)
                                : hairline,
                            borderRadius: BorderRadius.circular(4),
                          ),
                          child: Text(
                            isAdmin ? '管理员' : '普通用户',
                            style: TextStyle(
                              fontSize: 9.5,
                              fontWeight: FontWeight.w500,
                              color: isAdmin ? accent : secondaryColor,
                            ),
                          ),
                        ),
                      ],
                    ],
                  ),
                  Text(
                    loggedIn
                        ? (grace ? '本地宽限 · 可控制 & 被控' : '可控制 & 被控')
                        : '仅被控模式',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 11,
                      color: secondaryColor,
                    ),
                  ),
                ],
              ),
            ),
            InkWell(
              borderRadius: BorderRadius.circular(6),
              onTap: () async {
                if (loggedIn) {
                  await BzwAuthController.to.logout();
                  showToast('已退出登录，切换为仅被控模式');
                } else {
                  await showBzwLoginDialog(context);
                }
              },
              child: Padding(
                padding:
                    const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                child: Text(
                  loggedIn ? '退出' : '登录',
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w500,
                    color: loggedIn ? secondaryColor : accent,
                  ),
                ),
              ),
            ),
          ],
        ),
      );
    });
  }
}
