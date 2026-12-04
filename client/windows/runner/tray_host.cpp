#include "tray_host.h"

#include "resource.h"

namespace {
constexpr UINT kTrayMessage = WM_APP + 42;
constexpr int kDropzoneHotkey = 1;
enum MenuItem : UINT { kOpen = 1, kDropzone, kQuit };
}  // namespace

TrayHost::TrayHost(HWND window, flutter::BinaryMessenger* messenger)
    : window_(window),
      taskbar_created_(RegisterWindowMessageW(L"TaskbarCreated")),
      channel_(messenger, "ru.oxwald.pass/tray",
               &flutter::StandardMethodCodec::GetInstance()) {
  icon_.cbSize = sizeof(icon_);
  icon_.hWnd = window;
  icon_.uID = 1;
  icon_.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
  icon_.uCallbackMessage = kTrayMessage;
  icon_.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDI_APP_ICON));
  wcscpy_s(icon_.szTip, L"OxwaldPass");
  AddIcon();
  hotkey_added_ = RegisterHotKey(window_, kDropzoneHotkey,
                                 MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT, 'O');
}

TrayHost::~TrayHost() {
  if (hotkey_added_) UnregisterHotKey(window_, kDropzoneHotkey);
  if (icon_added_) Shell_NotifyIconW(NIM_DELETE, &icon_);
}

void TrayHost::AddIcon() {
  icon_added_ = Shell_NotifyIconW(NIM_ADD, &icon_);
}

bool TrayHost::HandleMessage(UINT message, WPARAM wparam, LPARAM lparam) {
  if (taskbar_created_ && message == taskbar_created_) {
    AddIcon();
    return true;
  }
  if (message == WM_HOTKEY && wparam == kDropzoneHotkey) {
    OpenDropzone();
    return true;
  }
  if (message != kTrayMessage) return false;
  if (lparam == WM_LBUTTONUP) {
    ShowWindowAndActivate();
  } else if (lparam == WM_RBUTTONUP) {
    ShowMenu();
  }
  return true;
}

void TrayHost::ShowWindowAndActivate() {
  if (IsIconic(window_)) ShowWindow(window_, SW_RESTORE);
  ShowWindow(window_, SW_SHOW);
  if (!SetForegroundWindow(window_)) FlashWindow(window_, TRUE);
}

void TrayHost::OpenDropzone() {
  ShowWindowAndActivate();
  channel_.InvokeMethod("openDropzone", nullptr);
}

void TrayHost::ShowMenu() {
  HMENU menu = CreatePopupMenu();
  if (!menu) return;
  AppendMenuW(menu, MF_STRING, kOpen, L"Открыть OxwaldPass");
  AppendMenuW(menu, MF_STRING, kDropzone, L"Открыть Dropzone");
  AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(menu, MF_STRING, kQuit, L"Выйти из приложения");

  POINT cursor{};
  GetCursorPos(&cursor);
  SetForegroundWindow(window_);
  const UINT selected = TrackPopupMenu(
      menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, cursor.x, cursor.y, 0, window_,
      nullptr);
  DestroyMenu(menu);
  PostMessageW(window_, WM_NULL, 0, 0);

  if (selected == kOpen) ShowWindowAndActivate();
  if (selected == kDropzone) OpenDropzone();
  if (selected == kQuit) PostMessageW(window_, WM_CLOSE, 0, 0);
}
