#include "flutter_window.h"

#include <flutter/standard_method_codec.h>

#include <optional>

#include "flutter/generated_plugin_registrant.h"
#include "utils.h"

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  SetChildContent(flutter_controller_->view()->GetNativeWindow());
  for (const auto& argument : GetCommandLineArguments()) {
    if (argument.rfind("oxwald-pass://", 0) == 0 && argument.size() <= 8192) {
      startup_link_ = argument;
      break;
    }
  }
  sso_pipe_ = std::make_unique<SsoPipe>(GetHandle());
  tray_ = std::make_unique<TrayHost>(GetHandle(),
                                    flutter_controller_->engine()->messenger());
  ingress_ = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
      flutter_controller_->engine()->messenger(), "ru.oxwald.pass/ingress",
      &flutter::StandardMethodCodec::GetInstance());
  ingress_->SetMethodCallHandler([this](const auto& call, auto result) {
    using flutter::EncodableList;
    using flutter::EncodableMap;
    using flutter::EncodableValue;
    if (call.method_name() == "takeEvents") {
      EncodableList events;
      if (startup_link_) {
        events.emplace_back(EncodableMap{
            {EncodableValue("type"), EncodableValue("link")},
            {EncodableValue("uri"), EncodableValue(*startup_link_)},
        });
        startup_link_.reset();
      }
      if (const auto request = sso_pipe_->TakeRequest()) {
        events.emplace_back(EncodableMap{
            {EncodableValue("type"), EncodableValue("sso")},
            {EncodableValue("id"), EncodableValue(request->id)},
            {EncodableValue("payload"),
             EncodableValue(std::vector<uint8_t>(request->json.begin(),
                                                 request->json.end()))},
        });
      }
      result->Success(EncodableValue(events));
    } else if (call.method_name() == "completeSso") {
      const auto* args = std::get_if<EncodableMap>(call.arguments());
      if (args) {
        const auto id = args->find(EncodableValue("id"));
        const auto response = args->find(EncodableValue("response"));
        if (id != args->end() && response != args->end()) {
          const auto request_id = id->second.TryGetLongValue();
          const auto* json = std::get_if<std::string>(&response->second);
          if (request_id && json) {
            result->Success(EncodableValue(sso_pipe_->Complete(*request_id, *json)));
            return;
          }
        }
      }
      result->Error("invalid_sso_response");
    } else {
      result->NotImplemented();
    }
  });

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::OnDestroy() {
  tray_.reset();
  sso_pipe_.reset();
  if (ingress_) {
    ingress_->SetMethodCallHandler(nullptr);
    ingress_.reset();
  }
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  if (tray_ && tray_->HandleMessage(message, wparam, lparam)) return 0;
  if (message == SsoPipe::kRequestReady && ingress_) {
    if (IsIconic(hwnd)) {
      ShowWindow(hwnd, SW_RESTORE);
    }
    if (!SetForegroundWindow(hwnd)) {
      FlashWindow(hwnd, TRUE);
    }
    ingress_->InvokeMethod("eventsAvailable", nullptr);
    return 0;
  }
  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
