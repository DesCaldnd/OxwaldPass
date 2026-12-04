#include "sso_pipe.h"

#include <sddl.h>

#include <vector>

namespace {

constexpr wchar_t kPipeName[] = LR"(\\.\pipe\oxwald-pass-sso)";
constexpr DWORD kIOTimeoutMs = 3000;
constexpr DWORD kConsentTimeoutMs = 120000;

PSECURITY_DESCRIPTOR CurrentUserSecurityDescriptor() {
  HANDLE token;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return nullptr;
  }
  DWORD size = 0;
  GetTokenInformation(token, TokenUser, nullptr, 0, &size);
  std::vector<uint8_t> data(size);
  const BOOL ok = GetTokenInformation(token, TokenUser, data.data(), size, &size);
  CloseHandle(token);
  if (!ok) {
    return nullptr;
  }

  const auto* user = reinterpret_cast<const TOKEN_USER*>(data.data());
  LPWSTR sid = nullptr;
  if (!ConvertSidToStringSidW(user->User.Sid, &sid)) {
    return nullptr;
  }
  const std::wstring sddl = std::wstring(L"D:P(A;;GA;;;") + sid + L")";
  LocalFree(sid);
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
    return nullptr;
  }
  return descriptor;
}

}  // namespace

SsoPipe::SsoPipe(HWND window)
    : window_(window),
      stop_(CreateEventW(nullptr, TRUE, FALSE, nullptr)),
      ready_(CreateEventW(nullptr, FALSE, FALSE, nullptr)),
      io_(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {
  if (stop_ && ready_ && io_) {
    worker_ = std::thread(&SsoPipe::Serve, this);
  }
}

SsoPipe::~SsoPipe() {
  if (worker_.joinable()) {
    SetEvent(stop_);
    worker_.join();
  }
  for (HANDLE event : {stop_, ready_, io_}) {
    if (event) {
      CloseHandle(event);
    }
  }
}

std::optional<SsoPipe::Request> SsoPipe::TakeRequest() {
  const std::lock_guard<std::mutex> guard(mutex_);
  if (delivered_ || !request_) {
    return std::nullopt;
  }
  delivered_ = true;
  return request_;
}

bool SsoPipe::Complete(int64_t id, const std::string& response) {
  if (response.empty() || response.size() > kMaxPayloadBytes) {
    return false;
  }
  const std::lock_guard<std::mutex> guard(mutex_);
  if (!request_ || request_->id != id || response_) {
    return false;
  }
  response_ = response;
  SetEvent(ready_);
  return true;
}

bool SsoPipe::WaitForIO(HANDLE pipe, OVERLAPPED& operation, DWORD timeout,
                        DWORD* size) {
  const HANDLE events[] = {stop_, io_};
  if (WaitForMultipleObjects(2, events, FALSE, timeout) == WAIT_OBJECT_0 + 1) {
    return GetOverlappedResult(pipe, &operation, size, FALSE) != FALSE;
  }
  CancelIoEx(pipe, &operation);
  GetOverlappedResult(pipe, &operation, size, TRUE);
  return false;
}

bool SsoPipe::Transfer(HANDLE pipe, void* data, DWORD size, bool read) {
  auto* bytes = static_cast<uint8_t*>(data);
  const ULONGLONG deadline = GetTickCount64() + kIOTimeoutMs;
  while (size != 0) {
    const ULONGLONG now = GetTickCount64();
    if (now >= deadline) {
      return false;
    }
    OVERLAPPED operation{};
    operation.hEvent = io_;
    ResetEvent(io_);
    DWORD transferred = 0;
    const BOOL done = read
                          ? ReadFile(pipe, bytes, size, &transferred, &operation)
                          : WriteFile(pipe, bytes, size, &transferred, &operation);
    if (!done &&
        (GetLastError() != ERROR_IO_PENDING ||
         !WaitForIO(pipe, operation, static_cast<DWORD>(deadline - now),
                    &transferred))) {
      return false;
    }
    if (transferred == 0) {
      return false;
    }
    bytes += transferred;
    size -= transferred;
  }
  return true;
}

void SsoPipe::Serve() {
  PSECURITY_DESCRIPTOR descriptor = CurrentUserSecurityDescriptor();
  if (!descriptor) {
    return;
  }
  SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
  const HANDLE pipe = CreateNamedPipeW(
      kPipeName,
      PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
      1, kMaxPayloadBytes + 4, kMaxPayloadBytes + 4, kIOTimeoutMs, &security);
  LocalFree(descriptor);
  if (pipe == INVALID_HANDLE_VALUE) {
    return;
  }

  while (WaitForSingleObject(stop_, 0) == WAIT_TIMEOUT) {
    OVERLAPPED connection{};
    connection.hEvent = io_;
    ResetEvent(io_);
    bool connected = ConnectNamedPipe(pipe, &connection) != FALSE;
    if (!connected) {
      const DWORD error = GetLastError();
      DWORD transferred = 0;
      connected = error == ERROR_PIPE_CONNECTED ||
                  (error == ERROR_IO_PENDING &&
                   WaitForIO(pipe, connection, INFINITE, &transferred));
    }
    if (connected) {
      HandleRequest(pipe);
    }
    DisconnectNamedPipe(pipe);
  }
  CloseHandle(pipe);
}

void SsoPipe::HandleRequest(HANDLE pipe) {
  uint8_t header[4];
  if (!Transfer(pipe, header, 4, true)) {
    return;
  }
  const DWORD size = (static_cast<DWORD>(header[0]) << 24) |
                     (static_cast<DWORD>(header[1]) << 16) |
                     (static_cast<DWORD>(header[2]) << 8) | header[3];
  if (size == 0 || size > kMaxPayloadBytes) {
    return;
  }
  std::string body(size, '\0');
  if (!Transfer(pipe, body.data(), size, true)) {
    return;
  }
  {
    const std::lock_guard<std::mutex> guard(mutex_);
    request_ = Request{++next_id_, std::move(body)};
    delivered_ = false;
    ResetEvent(ready_);
  }
  PostMessageW(window_, kRequestReady, 0, 0);

  const HANDLE events[] = {stop_, ready_};
  const DWORD result = WaitForMultipleObjects(2, events, FALSE, kConsentTimeoutMs);
  std::string reply;
  {
    const std::lock_guard<std::mutex> guard(mutex_);
    if (result == WAIT_OBJECT_0 + 1 && response_) {
      reply = std::move(*response_);
    }
    request_.reset();
    response_.reset();
  }
  if (result == WAIT_OBJECT_0) {
    return;
  }
  if (reply.empty()) {
    reply = R"({"error":"access_denied"})";
  }
  const auto length = static_cast<uint32_t>(reply.size());
  for (size_t index = 0; index < 4; ++index) {
    header[index] = static_cast<uint8_t>(length >> ((3 - index) * 8));
  }
  if (Transfer(pipe, header, 4, false) &&
      Transfer(pipe, reply.data(), length, false)) {
    // Let the client read the reply and close. DisconnectNamedPipe discards
    // unread data, and FlushFileBuffers would wait on the peer without a limit.
    uint8_t ignored;
    Transfer(pipe, &ignored, 1, true);
  }
}
