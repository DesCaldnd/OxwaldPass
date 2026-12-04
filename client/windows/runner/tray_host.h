#ifndef RUNNER_TRAY_HOST_H_
#define RUNNER_TRAY_HOST_H_

#include <windows.h>
#include <shellapi.h>

#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>

class TrayHost {
 public:
  TrayHost(HWND window, flutter::BinaryMessenger* messenger);
  ~TrayHost();

  bool HandleMessage(UINT message, WPARAM wparam, LPARAM lparam);

 private:
  void AddIcon();
  void ShowWindowAndActivate();
  void OpenDropzone();
  void ShowMenu();

  HWND window_;
  NOTIFYICONDATAW icon_{};
  UINT taskbar_created_;
  bool icon_added_ = false;
  bool hotkey_added_ = false;
  flutter::MethodChannel<flutter::EncodableValue> channel_;
};

#endif  // RUNNER_TRAY_HOST_H_
