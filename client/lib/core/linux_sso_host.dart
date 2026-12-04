import 'dart:async';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:oxwald_auth/oxwald_auth.dart';

import 'native_ingress.dart';

/// Serves the OxwaldAuth length-prefixed desktop protocol within one Linux UID.
class LinuxSsoHost {
  LinuxSsoHost._(this._server, this._lock, this._path, this._uid);

  static const _solSocket = 1;
  static const _soPeerCred = 17;
  static const _privateDirectoryPermissions = 0x3f;
  static const _fileTypeMask = 0xf000;
  static const _socketFileType = 0xc000;

  final ServerSocket _server;
  final RandomAccessFile _lock;
  final String _path;
  final int _uid;
  final _peers = <Socket>{};
  bool _closed = false;

  static Future<LinuxSsoHost?> start(
    Future<String?> Function(NativeSso) request, {
    String? runtimeDirectory,
  }) async {
    if (!Platform.isLinux) return null;
    final runtime = runtimeDirectory ?? Platform.environment['XDG_RUNTIME_DIR'];
    if (runtime == null || !runtime.startsWith('/')) return null;
    final runtimeStat = await FileStat.stat(runtime);
    if (runtimeStat.type != FileSystemEntityType.directory ||
        runtimeStat.mode & _privateDirectoryPermissions != 0) {
      return null;
    }

    final directory = Directory('$runtime/oxwald-pass');
    final endpoint = File('${directory.path}/sso.sock');
    final directoryType = await FileSystemEntity.type(
      directory.path,
      followLinks: false,
    );
    if (directoryType == FileSystemEntityType.notFound) {
      await directory.create();
    } else if (directoryType != FileSystemEntityType.directory) {
      return null;
    }
    if (!await _chmod('0700', directory.path)) return null;

    final lockPath = '${directory.path}/sso.lock';
    if (await FileSystemEntity.isLink(lockPath)) return null;
    final lock = await File(lockPath).open(mode: FileMode.append);
    ServerSocket? socket;
    bool started = false;
    try {
      await lock.lock(FileLock.exclusive);
      if (await FileSystemEntity.isLink(endpoint.path)) return null;
      final old = await endpoint.stat();
      if (old.mode & _fileTypeMask == _socketFileType) {
        await endpoint.delete();
      }
      final uid = DynamicLibrary.process()
          .lookupFunction<Uint32 Function(), int Function()>('geteuid')();
      socket = await ServerSocket.bind(
        InternetAddress(endpoint.path, type: InternetAddressType.unix),
        0,
      );
      if (!await _chmod('0600', endpoint.path)) return null;
      final host = LinuxSsoHost._(socket, lock, endpoint.path, uid);
      socket.listen((peer) => unawaited(host._serve(peer, request)));
      started = true;
      return host;
    } on FileSystemException {
      // Another hub instance can already own this path.
      return null;
    } finally {
      if (!started) {
        try {
          if (socket != null) await _closeSocket(socket, endpoint);
        } finally {
          await lock.close();
        }
      }
    }
  }

  static Future<bool> _chmod(String mode, String path) async {
    final result = await Process.run('/bin/chmod', [mode, '--', path]);
    return result.exitCode == 0;
  }

  Future<void> _serve(
    Socket peer,
    Future<String?> Function(NativeSso) request,
  ) async {
    if (_closed || _peers.length >= 16) {
      peer.destroy();
      return;
    }
    _peers.add(peer);
    StreamIterator<Uint8List>? reader;
    try {
      final credentials = peer.getRawOption(
        RawSocketOption(_solSocket, _soPeerCred, Uint8List(12)),
      );
      if (credentials.length < 12 ||
          ByteData.sublistView(credentials).getUint32(4, Endian.host) != _uid) {
        return;
      }
      reader = StreamIterator(peer);
      final payload = await _read(reader).timeout(const Duration(seconds: 3));
      final ingress = NativeSso.parse(
        payload,
        redirectUri: 'oxwald-sso://desktop',
      );
      if (ingress == null) {
        await _reply(peer, {'error': 'invalid_request'});
        return;
      }
      // The callback can return a Future<String> even though denial is nullable.
      final code = await request(ingress)
          .then<String?>((code) => code)
          .timeout(const Duration(seconds: 115), onTimeout: () => null);
      await _reply(
        peer,
        code == null
            ? {'error': 'access_denied'}
            : {
                'authorization_code': code,
                'state': ingress.state,
                'redirect_uri': ingress.redirectUri,
              },
      );
    } on Exception {
      // A malformed frame, stalled peer, or closed socket ends this request.
    } finally {
      await reader?.cancel();
      _peers.remove(peer);
      peer.destroy();
    }
  }

  Future<Map<String, Object?>> _read(StreamIterator<Uint8List> reader) async {
    final buffer = BytesBuilder(copy: false);
    int? expected;
    while (await reader.moveNext()) {
      buffer.add(reader.current);
      if (buffer.length < 4) continue;
      expected ??= ByteData.sublistView(
        buffer.toBytes(),
      ).getUint32(0, Endian.big);
      if (expected == 0 || expected > maxDesktopSsoMessageBytes) {
        throw const FormatException('Invalid desktop SSO frame length');
      }
      if (buffer.length >= expected + 4) {
        return DesktopSsoFraming.decode(buffer.takeBytes());
      }
    }
    throw const FormatException('Incomplete desktop SSO frame');
  }

  Future<void> _reply(Socket peer, Map<String, Object?> response) async {
    peer.add(DesktopSsoFraming.encode(response));
    await peer.flush().timeout(const Duration(seconds: 3));
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    for (final peer in _peers) {
      peer.destroy();
    }
    try {
      await _closeSocket(_server, File(_path));
    } finally {
      await _lock.close();
    }
  }

  static Future<void> _closeSocket(ServerSocket server, File endpoint) async {
    await server.close();
    try {
      await endpoint.delete();
    } on PathNotFoundException {
      // The Dart runtime already unlinked the Unix socket when closing it.
    }
  }
}
