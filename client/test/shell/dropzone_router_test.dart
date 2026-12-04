import 'package:flutter_test/flutter_test.dart';
import 'package:oxwald_pass/features/dropzone/dropzone_router.dart';
import 'package:oxwald_pass/shell/hub_catalog.dart';
import 'package:oxwald_proto/oxwald_proto.dart';

CatalogApp _app(String id, FileHandler handler, {bool installed = true}) => (
  manifest: AppManifest(appId: id, fileHandlers: [handler]),
  installed: installed,
  supported: true,
);

void main() {
  test(
    'matches local file names without asking uninstalled apps to open them',
    () {
      final apps = [
        _app('buffer', FileHandler(mimeTypes: ['*/*'])),
        _app('ibook', FileHandler(extensions: ['.oxibook'])),
        _app(
          'uninstalled',
          FileHandler(extensions: ['.oxibook']),
          installed: false,
        ),
      ];
      final result = matchDropzoneTargets(
        SharedContent(
          files: [
            SharedItem(
              name: 'Чтение.oxibook',
              mimeType: 'application/octet-stream',
              uri: Uri.file('/books/sample.oxibook'),
            ),
          ],
        ),
        apps,
      );
      expect(result.map((target) => target.app.appId), ['ibook', 'buffer']);
    },
  );

  test('prefers the declared magnet handler to the plain-text fallback', () {
    final result = matchDropzoneTargets(
      const SharedContent(text: 'magnet:?xt=urn:btih:example'),
      [
        _app('buffer', FileHandler(mimeTypes: ['text/*'])),
        _app('torrent', FileHandler(extensions: ['magnet:'])),
      ],
    );
    expect(result.map((target) => target.app.appId), ['torrent', 'buffer']);
  });

  test('multiple files require a target that handles all selected formats', () {
    final content = SharedContent(
      files: [
        SharedItem(
          name: 'book.oxibook',
          mimeType: 'application/octet-stream',
          uri: Uri.parse('content://example/book'),
        ),
        SharedItem(
          name: 'cover.jpg',
          mimeType: 'image/jpeg',
          uri: Uri.parse('content://example/cover'),
        ),
      ],
    );
    final result = matchDropzoneTargets(content, [
      _app('ibook', FileHandler(extensions: ['.oxibook'])),
      _app('buffer', FileHandler(mimeTypes: ['*/*'])),
    ]);
    expect(result.single.app.appId, 'buffer');
    expect(result.single.matches, hasLength(2));
  });
}
