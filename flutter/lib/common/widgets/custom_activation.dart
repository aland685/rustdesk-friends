import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:get/get.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/models/platform_model.dart';

final RxMap<String, dynamic> customUpdateInfo = <String, dynamic>{}.obs;

Map<String, dynamic> getCustomLicenseStatus() {
  try {
    final raw = bind.mainCustomLicenseStatus();
    final decoded = jsonDecode(raw);
    if (decoded is Map<String, dynamic>) return decoded;
  } catch (_) {}
  return {'activated': false, 'machine_id': '', 'code_masked': ''};
}

bool isCustomActivated() => getCustomLicenseStatus()['activated'] == true;

bool _noticeShownThisSession = false;
bool _updateCheckedThisSession = false;
bool _silentVerifiedThisSession = false;
Timer? _heartbeatTimer;

Future<void> _runSilentVerify(VoidCallback onRefresh) async {
  try {
    final raw = await bind.mainCustomSilentVerify();
    final res = jsonDecode(raw) as Map<String, dynamic>;
    if (res['revoked'] == true || res['config_updated'] == true) {
      final curHost = bind.mainGetOptionSync(key: 'custom-rendezvous-server');
      await bind.mainSetOption(key: 'custom-rendezvous-server', value: curHost);
      onRefresh();
      if (res['revoked'] == true) {
        showToast('本机激活凭证已失效或被吊销，已切换为普通模式');
      }
    }
  } catch (_) {}
}

void showFirstRunNoticeAndCheckUpdate(VoidCallback onRefresh) {
  if (!isDesktop) return;
  if (!_silentVerifiedThisSession && isCustomActivated()) {
    _silentVerifiedThisSession = true;
    Future.delayed(const Duration(seconds: 2), () => _runSilentVerify(onRefresh));
    _heartbeatTimer ??= Timer.periodic(const Duration(hours: 8), (_) {
      if (isCustomActivated()) {
        _runSilentVerify(onRefresh);
      }
    });
  }
  if (!_updateCheckedThisSession) {
    _updateCheckedThisSession = true;
    final enableCheck = mainGetLocalBoolOptionSync(kOptionEnableCheckUpdate);
    if (enableCheck) {
      Future.delayed(const Duration(seconds: 3), () {
        checkCustomUpdate(silentIfLatest: true, showDialogOnUpdate: false);
      });
    }
  }
  if (_noticeShownThisSession || isCustomActivated()) return;
  _noticeShownThisSession = true;
  Future.delayed(const Duration(milliseconds: 500), () {
    gFFI.dialogManager.show((setState, close, context) {
      return CustomAlertDialog(
        title: const Text('内部使用提示'),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Text(
            '本客户端仅限作者亲友内部使用，非授权人员请退出；如需解锁专属高速中继服务，请输入激活码。',
          ),
        ),
        actions: [
          dialogButton('退出', isOutline: true, onPressed: () {
            close();
            exit(0);
          }),
          dialogButton('仅作为普通版使用', isOutline: true, onPressed: () {
            close();
          }),
          dialogButton('输入激活码', onPressed: () {
            close();
            showCustomActivationDialog(onRefresh);
          }),
        ],
      );
    });
  });
}

void showCustomActivationDialog(VoidCallback? onRefresh) {
  final status = getCustomLicenseStatus();
  final activated = status['activated'] == true;
  final machineId = (status['machine_id'] ?? '').toString();
  final codeMasked = (status['code_masked'] ?? '').toString();
  final codeCtrl = TextEditingController();
  final offlineCtrl = TextEditingController();
  var isOffline = false;
  var loading = false;
  var errText = '';

  gFFI.dialogManager.show((setState, close, context) {
    Future<void> doActivate() async {
      final input = isOffline ? offlineCtrl.text.trim() : codeCtrl.text.trim();
      if (input.isEmpty) {
        setState(() => errText = isOffline ? '请粘贴离线授权凭证' : '请输入激活码');
        return;
      }
      setState(() {
        loading = true;
        errText = '';
      });
      try {
        final raw = isOffline
            ? await bind.mainCustomActivateOffline(payload: input)
            : await bind.mainCustomActivate(code: input);
        final res = jsonDecode(raw) as Map<String, dynamic>;
        if (res['ok'] == true) {
          final curHost = bind.mainGetOptionSync(key: 'custom-rendezvous-server');
          await bind.mainSetOption(key: 'custom-rendezvous-server', value: curHost);
          close();
          onRefresh?.call();
          final initPw = (res['init_password'] ?? '').toString();
          _showActivationSuccessDialog(initPw);
        } else {
          setState(() {
            loading = false;
            errText = (res['error'] ?? '激活失败').toString();
          });
        }
      } catch (e) {
        setState(() {
          loading = false;
          errText = '激活请求异常: $e';
        });
      }
    }

    return CustomAlertDialog(
      title: Text(activated ? '已激活专属中继服务' : '激活专属中继服务'),
      content: ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 420, maxWidth: 460),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Text('本机设备指纹：', style: TextStyle(fontSize: 13)),
                Expanded(
                  child: SelectableText(
                    machineId,
                    style: const TextStyle(fontSize: 12, fontFamily: 'monospace'),
                  ),
                ),
                IconButton(
                  tooltip: '复制设备指纹',
                  icon: const Icon(Icons.copy, size: 16),
                  onPressed: () {
                    Clipboard.setData(ClipboardData(text: machineId));
                    showToast('已复制设备指纹');
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            if (activated) ...[
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: Colors.green.withOpacity(0.1),
                  borderRadius: BorderRadius.circular(6),
                ),
                child: Row(
                  children: [
                    const Icon(Icons.verified, color: Colors.green, size: 18),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        '状态：已激活（授权码 $codeMasked）\n专属高速中继服务已开启，网络设置已脱敏保护。',
                        style: const TextStyle(fontSize: 13),
                      ),
                    ),
                  ],
                ),
              ),
            ] else ...[
              Row(
                children: [
                  ChoiceChip(
                    label: const Text('在线激活'),
                    selected: !isOffline,
                    onSelected: loading
                        ? null
                        : (v) {
                            if (v) {
                              setState(() {
                                isOffline = false;
                                errText = '';
                              });
                            }
                          },
                  ),
                  const SizedBox(width: 8),
                  ChoiceChip(
                    label: const Text('离线激活'),
                    selected: isOffline,
                    onSelected: loading
                        ? null
                        : (v) {
                            if (v) {
                              setState(() {
                                isOffline = true;
                                errText = '';
                              });
                            }
                          },
                  ),
                ],
              ),
              const SizedBox(height: 8),
              if (!isOffline)
                TextField(
                  controller: codeCtrl,
                  enabled: !loading,
                  decoration: InputDecoration(
                    labelText: '请输入激活码',
                    hintText: '例如：RD-XXXX-XXXX-XXXX',
                    errorText: errText.isEmpty ? null : errText,
                  ),
                  onSubmitted: (_) => loading ? null : doActivate(),
                )
              else
                TextField(
                  controller: offlineCtrl,
                  enabled: !loading,
                  minLines: 4,
                  maxLines: 6,
                  style: const TextStyle(fontSize: 12, fontFamily: 'monospace'),
                  decoration: InputDecoration(
                    labelText: '请粘贴离线授权凭证',
                    hintText: '支持完整 License JSON 或 Base64 编码凭证',
                    border: const OutlineInputBorder(),
                    errorText: errText.isEmpty ? null : errText,
                  ),
                ),
            ],
          ],
        ),
      ),
      actions: [
        dialogButton('检查更新', isOutline: true, onPressed: loading ? null : () {
          close();
          checkCustomUpdate(silentIfLatest: false);
        }),
        dialogButton('关闭', isOutline: true, onPressed: loading ? null : close),
        if (!activated)
          dialogButton(
            loading ? '激活中...' : '立即激活',
            onPressed: loading ? null : doActivate,
          ),
      ],
    );
  });
}

void _showActivationSuccessDialog(String initPw) {
  gFFI.dialogManager.show((setState, close, context) {
    return CustomAlertDialog(
      title: const Text('激活成功'),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 440),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('专属中继服务已开启，以下初始固定密码仅本次显示（激活后台不留存），请妥善记录：'),
            const SizedBox(height: 10),
            if (initPw.isNotEmpty)
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                decoration: BoxDecoration(
                  color: Colors.blueGrey.withOpacity(0.12),
                  borderRadius: BorderRadius.circular(6),
                ),
                child: Row(
                  children: [
                    Expanded(
                      child: SelectableText(
                        initPw,
                        style: const TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.bold,
                            fontFamily: 'monospace'),
                      ),
                    ),
                    IconButton(
                      tooltip: '复制密码',
                      icon: const Icon(Icons.copy, size: 18),
                      onPressed: () {
                        Clipboard.setData(ClipboardData(text: initPw));
                        showToast('已复制固定密码');
                      },
                    ),
                  ],
                ),
              ),
            const SizedBox(height: 8),
            const Text(
              '提示：您随时可以在“安全设置”中修改固定密码，或切换为“仅使用一次性密码”，原密码将立即失效。',
              style: TextStyle(fontSize: 12, color: Colors.grey),
            ),
          ],
        ),
      ),
      actions: [
        dialogButton('我已记录', onPressed: close),
      ],
    );
  });
}

void showCustomUpdateDialogFromInfo() {
  if (customUpdateInfo['has_update'] != true) {
    checkCustomUpdate(silentIfLatest: false, showDialogOnUpdate: true);
    return;
  }
  final tag = (customUpdateInfo['tag_name'] ?? '').toString();
  final dlUrl = (customUpdateInfo['download_url'] ?? '').toString();
  final shaUrl = (customUpdateInfo['sha256_url'] ?? '').toString();
  _showCustomUpdateDialog(tag, dlUrl, shaUrl);
}

String _formatBytes(int bytes) {
  if (bytes <= 0) return '0 B';
  const kb = 1024;
  const mb = 1024 * 1024;
  if (bytes >= mb) {
    return '${(bytes / mb).toStringAsFixed(1)} MB';
  }
  if (bytes >= kb) {
    return '${(bytes / kb).toStringAsFixed(1)} KB';
  }
  return '$bytes B';
}

void _showCustomUpdateDialog(String tag, String dlUrl, String shaUrl) {
  var downloading = false;
  var errText = '';
  var progressStage = '';
  var progressMsg = '';
  var downloadedBytes = 0;
  var totalBytes = 0;
  var progressPercent = 0;
  Timer? progressTimer;

  final progressFile = File(
    '${Directory.systemTemp.path}${Platform.pathSeparator}rustdesk_friends_update_progress.json',
  );

  void stopProgressPolling() {
    progressTimer?.cancel();
    progressTimer = null;
  }

  gFFI.dialogManager.show((setState, close, context) {
    Future<void> startUpgrade() async {
      try {
        if (progressFile.existsSync()) {
          progressFile.deleteSync();
        }
      } catch (_) {}
      setState(() {
        downloading = true;
        errText = '';
        progressStage = 'sha256';
        progressMsg = '正在获取校验文件...';
        downloadedBytes = 0;
        totalBytes = 0;
        progressPercent = 0;
      });
      stopProgressPolling();
      progressTimer = Timer.periodic(const Duration(milliseconds: 200), (_) {
        if (!context.mounted) {
          stopProgressPolling();
          return;
        }
        try {
          if (!progressFile.existsSync()) return;
          final raw = progressFile.readAsStringSync();
          if (raw.trim().isEmpty) return;
          final decoded = jsonDecode(raw);
          if (decoded is! Map<String, dynamic>) return;
          setState(() {
            progressStage = (decoded['stage'] ?? '').toString();
            progressMsg = (decoded['message'] ?? '').toString();
            downloadedBytes = (decoded['downloaded'] as num?)?.toInt() ?? 0;
            totalBytes = (decoded['total'] as num?)?.toInt() ?? 0;
            progressPercent = (decoded['percent'] as num?)?.toInt() ?? 0;
          });
        } catch (_) {}
      });
      try {
        final upRaw = await bind.mainCustomInstallUpdate(
            downloadUrl: dlUrl, sha256Url: shaUrl);
        stopProgressPolling();
        final upRes = jsonDecode(upRaw) as Map<String, dynamic>;
        if (upRes['ok'] == true) {
          if (context.mounted) close();
          if (upRes['installed'] != true) {
            exit(0);
          }
        } else if (context.mounted) {
          setState(() {
            downloading = false;
            errText = (upRes['error'] ?? '升级失败').toString();
          });
        }
      } catch (e) {
        stopProgressPolling();
        if (context.mounted) {
          setState(() {
            downloading = false;
            errText = '升级异常: $e';
          });
        }
      }
    }

    final bool hasExactProgress =
        progressStage == 'downloading' && totalBytes > 0;
    final double? indicatorValue = hasExactProgress
        ? (downloadedBytes / totalBytes).clamp(0.0, 1.0)
        : (progressStage == 'done' ? 1.0 : null);
    final String detailText = hasExactProgress
        ? '${_formatBytes(downloadedBytes)} / ${_formatBytes(totalBytes)} ($progressPercent%)'
        : (progressStage == 'downloading' && downloadedBytes > 0
            ? '已下载 ${_formatBytes(downloadedBytes)}'
            : '');

    return CustomAlertDialog(
      title: Text('发现新版本 $tag'),
      content: PopScope(
        canPop: !downloading,
        onPopInvoked: (didPop) {
          if (didPop) stopProgressPolling();
        },
        child: ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 380, maxWidth: 440),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('检测到专属更新通道新版本，校验 SHA-256 后将自动覆盖升级并重启。'),
              if (downloading) ...[
                const SizedBox(height: 14),
                LinearProgressIndicator(value: indicatorValue),
                const SizedBox(height: 8),
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Expanded(
                      child: Text(
                        progressMsg.isEmpty ? '正在准备更新...' : progressMsg,
                        style: const TextStyle(fontSize: 12),
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                    if (detailText.isNotEmpty) ...[
                      const SizedBox(width: 8),
                      Text(
                        detailText,
                        style: const TextStyle(
                          fontSize: 12,
                          fontFamily: 'monospace',
                        ),
                      ),
                    ],
                  ],
                ),
              ],
              if (errText.isNotEmpty) ...[
                const SizedBox(height: 8),
                Text(errText,
                    style: const TextStyle(color: Colors.red, fontSize: 12)),
              ]
            ],
          ),
        ),
      ),
      actions: [
        dialogButton('暂不更新', isOutline: true, onPressed: downloading ? null : () {
          stopProgressPolling();
          close();
        }),
        dialogButton(
          downloading
              ? (progressStage == 'installing'
                  ? '安装重启中...'
                  : (hasExactProgress ? '下载中 $progressPercent%' : '更新中...'))
              : '立即升级',
          onPressed: downloading ? null : startUpgrade,
        ),
      ],
    );
  });
}

Future<void> checkCustomUpdate(
    {required bool silentIfLatest, bool showDialogOnUpdate = true}) async {
  try {
    final raw = await bind.mainCustomCheckUpdate();
    final res = jsonDecode(raw) as Map<String, dynamic>;
    if (res['has_update'] != true) {
      customUpdateInfo.clear();
      if (!silentIfLatest) {
        final err = (res['error'] ?? '').toString();
        showToast(err.isNotEmpty ? err : '当前已是最新版本');
      }
      return;
    }
    customUpdateInfo.assignAll(res);
    if (showDialogOnUpdate) {
      final tag = (res['tag_name'] ?? '').toString();
      final dlUrl = (res['download_url'] ?? '').toString();
      final shaUrl = (res['sha256_url'] ?? '').toString();
      _showCustomUpdateDialog(tag, dlUrl, shaUrl);
    }
  } catch (e) {
    if (!silentIfLatest) showToast('检查更新失败: $e');
  }
}

Widget buildCustomCheckUpdateButton() {
  final hasUpdate = customUpdateInfo['has_update'] == true;
  return InkWell(
    onTap: () => checkCustomUpdate(silentIfLatest: false),
    borderRadius: BorderRadius.circular(12),
    child: Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      margin: const EdgeInsets.only(right: 6, top: 2),
      decoration: BoxDecoration(
        color: hasUpdate
            ? Colors.orange.withOpacity(0.18)
            : Colors.blueGrey.withOpacity(0.12),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: hasUpdate ? Colors.orange : Colors.blueGrey.withOpacity(0.5),
          width: 0.8,
        ),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(
            Icons.system_update_alt,
            size: 13,
            color: hasUpdate ? Colors.orange : Colors.blueGrey,
          ),
          const SizedBox(width: 4),
          Text(
            hasUpdate ? '有新版本' : '检查更新',
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w600,
              color: hasUpdate ? Colors.orange : Colors.blueGrey,
            ),
          ),
        ],
      ),
    ),
  );
}

Widget buildCustomActivationButton(VoidCallback onRefresh) {
  final activated = isCustomActivated();
  return InkWell(
    onTap: () => showCustomActivationDialog(onRefresh),
    borderRadius: BorderRadius.circular(12),
    child: Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      margin: const EdgeInsets.only(right: 6, top: 2),
      decoration: BoxDecoration(
        color: activated
            ? Colors.green.withOpacity(0.14)
            : MyTheme.accent.withOpacity(0.14),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: activated ? Colors.green : MyTheme.accent,
          width: 0.8,
        ),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(
            activated ? Icons.verified : Icons.vpn_key_outlined,
            size: 13,
            color: activated ? Colors.green : MyTheme.accent,
          ),
          const SizedBox(width: 4),
          Text(
            activated ? '已激活' : '激活',
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w600,
              color: activated ? Colors.green : MyTheme.accent,
            ),
          ),
        ],
      ),
    ),
  );
}
