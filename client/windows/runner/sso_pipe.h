#ifndef RUNNER_SSO_PIPE_H_
#define RUNNER_SSO_PIPE_H_

#include <windows.h>

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

class SsoPipe {
 public:
  struct Request {
    int64_t id;
    std::string json;
  };

  static constexpr UINT kRequestReady = WM_APP + 41;

  explicit SsoPipe(HWND window);
  ~SsoPipe();

  std::optional<Request> TakeRequest();
  bool Complete(int64_t id, const std::string& response);

 private:
  static constexpr DWORD kMaxPayloadBytes = 64 * 1024;
  void Serve();
  bool Transfer(HANDLE pipe, void* data, DWORD size, bool read);
  bool WaitForIO(HANDLE pipe, OVERLAPPED& operation, DWORD timeout,
                 DWORD* size);
  void HandleRequest(HANDLE pipe);

  const HWND window_;
  HANDLE stop_ = nullptr;
  HANDLE ready_ = nullptr;
  HANDLE io_ = nullptr;
  std::thread worker_;
  std::mutex mutex_;
  int64_t next_id_ = 0;
  std::optional<Request> request_;
  std::optional<std::string> response_;
  bool delivered_ = false;
};

#endif
