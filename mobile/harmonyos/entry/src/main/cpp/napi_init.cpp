#include <napi/native_api.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr int kTimeoutMs = 60000;
constexpr size_t kMaxOutput = 1 << 20;
constexpr size_t kMaxArgs = 32;
constexpr size_t kMaxArgBytes = 64 * 1024;
constexpr size_t kMaxStdinBytes = 1 << 20;

const char* kCandidateBins[] = {
    "/data/storage/el1/bundle/libs/arm64/tsg-ohos-core",
    "/data/storage/el1/bundle/libs/arm64-v8a/tsg-ohos-core",
};

std::string JsonEscape(const std::string& in) {
  std::string out;
  out.reserve(in.size() + 16);
  for (char c : in) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (static_cast<unsigned char>(c) < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned char>(c));
          out += buf;
        } else {
          out.push_back(c);
        }
    }
  }
  return out;
}

std::string ErrorJson(const std::string& message) {
  return "{\"ok\":false,\"error\":\"" + JsonEscape(message) + "\"}";
}

bool GetString(napi_env env, napi_value value, std::string* out) {
  size_t len = 0;
  if (napi_get_value_string_utf8(env, value, nullptr, 0, &len) != napi_ok) {
    return false;
  }
  std::vector<char> buf(len + 1, '\0');
  size_t copied = 0;
  if (napi_get_value_string_utf8(env, value, buf.data(), buf.size(), &copied) != napi_ok) {
    return false;
  }
  out->assign(buf.data(), copied);
  return true;
}

std::string FindBinary() {
  for (const char* candidate : kCandidateBins) {
    if (access(candidate, X_OK) == 0) {
      return std::string(candidate);
    }
  }
  return std::string();
}

// Parses the JS signature run(args: string[], stdin?: string) shared by the
// synchronous and Promise-based entry points.
bool ParseCoreArgs(napi_env env, size_t argc, napi_value* argv,
                   std::vector<std::string>* args, std::string* stdinText,
                   std::string* error) {
  if (argc < 1) {
    *error = "需要参数：args 字符串数组，可选 stdin 字符串";
    return false;
  }
  bool isArray = false;
  if (napi_is_array(env, argv[0], &isArray) != napi_ok || !isArray) {
    *error = "第一个参数必须是字符串数组";
    return false;
  }
  uint32_t len = 0;
  if (napi_get_array_length(env, argv[0], &len) != napi_ok) {
    *error = "无法读取 args 数组长度";
    return false;
  }
  if (len == 0 || len > kMaxArgs) {
    *error = "参数数量需在 1–32 之间";
    return false;
  }
  size_t totalBytes = 0;
  args->clear();
  args->reserve(len);
  for (uint32_t i = 0; i < len; i++) {
    napi_value item = nullptr;
    std::string str;
    if (napi_get_element(env, argv[0], i, &item) != napi_ok || !GetString(env, item, &str)) {
      *error = "args 仅支持字符串元素";
      return false;
    }
    if (str.find('\0') != std::string::npos) {
      // execv 直接传参，不需要 shell 转义；NUL 会被 C 字符串截断，直接拒绝。
      *error = "参数包含非法 NUL 字符";
      return false;
    }
    totalBytes += str.size();
    if (totalBytes > kMaxArgBytes) {
      *error = "参数总大小超过 64KB 上限";
      return false;
    }
    args->push_back(str);
  }
  if (argc >= 2) {
    napi_valuetype type = napi_undefined;
    if (napi_typeof(env, argv[1], &type) == napi_ok && type == napi_string) {
      if (!GetString(env, argv[1], stdinText)) {
        stdinText->clear();
      }
    }
  }
  if (stdinText->size() > kMaxStdinBytes) {
    *error = "stdin 超过 1MB 上限";
    return false;
  }
  return true;
}

void CloseFd(int* fd) {
  if (*fd >= 0) {
    close(*fd);
    *fd = -1;
  }
}

std::string RunCore(const std::vector<std::string>& args, const std::string& stdinText) {
  if (args.empty() || args.size() > kMaxArgs) {
    return ErrorJson("参数数量需在 1–32 之间");
  }
  std::string bin = FindBinary();
  if (bin.empty()) {
    return ErrorJson("未找到 HAP 内解压的 tsg-ohos-core（需要 API 24+ PC/2in1 与 extractNativeLibs）");
  }

  int inPipe[2] = {-1, -1};
  int outPipe[2] = {-1, -1};
  if (pipe(inPipe) != 0) {
    return ErrorJson("创建输入管道失败");
  }
  if (pipe(outPipe) != 0) {
    CloseFd(&inPipe[0]);
    CloseFd(&inPipe[1]);
    return ErrorJson("创建输出管道失败");
  }

  std::vector<char*> argv;
  argv.reserve(args.size() + 2);
  argv.push_back(const_cast<char*>(bin.c_str()));
  for (const auto& arg : args) {
    argv.push_back(const_cast<char*>(arg.c_str()));
  }
  argv.push_back(nullptr);

  pid_t pid = fork();
  if (pid < 0) {
    CloseFd(&inPipe[0]);
    CloseFd(&inPipe[1]);
    CloseFd(&outPipe[0]);
    CloseFd(&outPipe[1]);
    return ErrorJson("fork 失败");
  }
  if (pid == 0) {
    dup2(inPipe[0], STDIN_FILENO);
    dup2(outPipe[1], STDOUT_FILENO);
    close(inPipe[0]);
    close(inPipe[1]);
    close(outPipe[0]);
    close(outPipe[1]);
    execv(bin.c_str(), argv.data());
    _exit(127);
  }

  CloseFd(&inPipe[0]);
  CloseFd(&outPipe[1]);
  fcntl(inPipe[1], F_SETFL, O_NONBLOCK);
  fcntl(outPipe[0], F_SETFL, O_NONBLOCK);

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kTimeoutMs);
  std::string output;
  size_t written = 0;
  bool stdinClosed = stdinText.empty();
  bool eofOut = false;
  bool reaped = false;
  bool timedOut = false;
  int status = 0;

  if (stdinClosed) {
    CloseFd(&inPipe[1]);
  }

  auto readAvailable = [&]() {
    char buf[4096];
    for (;;) {
      ssize_t n = read(outPipe[0], buf, sizeof(buf));
      if (n > 0) {
        if (output.size() + static_cast<size_t>(n) <= kMaxOutput) {
          output.append(buf, static_cast<size_t>(n));
        }
        continue;
      }
      if (n == 0) {
        eofOut = true;
      } else if (errno == EINTR) {
        continue;
      }
      break;
    }
  };

  while (!reaped || !eofOut) {
    // Keep feeding stdin and draining stdout in the same loop. Non-blocking
    // pipes avoid deadlock when the child writes output before reading stdin.
    if (!stdinClosed) {
      while (written < stdinText.size()) {
        ssize_t n = write(inPipe[1], stdinText.data() + written, stdinText.size() - written);
        if (n > 0) {
          written += static_cast<size_t>(n);
          continue;
        }
        if (n < 0 && errno == EINTR) {
          continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
          break;
        }
        CloseFd(&inPipe[1]);
        stdinClosed = true;
        break;
      }
      if (!stdinClosed && written >= stdinText.size()) {
        CloseFd(&inPipe[1]);
        stdinClosed = true;
      }
    }

    readAvailable();

    if (!reaped) {
      pid_t done = waitpid(pid, &status, WNOHANG);
      if (done == pid) {
        reaped = true;
      } else if (done < 0 && errno != EINTR) {
        reaped = true;
      }
    }
    if (reaped && eofOut) {
      break;
    }

    if (std::chrono::steady_clock::now() >= deadline) {
      timedOut = true;
      break;
    }

    struct pollfd fds[2];
    nfds_t count = 0;
    if (!eofOut) {
      fds[count].fd = outPipe[0];
      fds[count].events = POLLIN;
      fds[count].revents = 0;
      count++;
    }
    if (!stdinClosed) {
      fds[count].fd = inPipe[1];
      fds[count].events = POLLOUT;
      fds[count].revents = 0;
      count++;
    }
    if (count == 0) {
      poll(nullptr, 0, 20);
    } else {
      poll(fds, count, 20);
    }
  }

  if (!reaped) {
    if (timedOut) {
      kill(pid, SIGKILL);
    }
    for (;;) {
      pid_t done = waitpid(pid, &status, 0);
      if (done == pid) {
        reaped = true;
        break;
      }
      if (done < 0 && errno == EINTR) {
        continue;
      }
      break;
    }
  }
  CloseFd(&inPipe[1]);
  // Drain anything left after child exit.
  if (!eofOut) {
    int flags = fcntl(outPipe[0], F_GETFL, 0);
    if (flags >= 0) {
      fcntl(outPipe[0], F_SETFL, flags & ~O_NONBLOCK);
    }
    readAvailable();
  }
  CloseFd(&outPipe[0]);

  if (timedOut) {
    return ErrorJson("执行超时（60 秒）");
  }
  if (output.empty()) {
    if (reaped && WIFEXITED(status)) {
      return ErrorJson("子进程无输出，退出码 " + std::to_string(WEXITSTATUS(status)));
    }
    return ErrorJson("子进程异常退出");
  }
  return output;
}

napi_value MakeString(napi_env env, const std::string& text) {
  napi_value ret = nullptr;
  if (napi_create_string_utf8(env, text.c_str(), text.size(), &ret) != napi_ok) {
    return nullptr;
  }
  return ret;
}

napi_value RunCoreNapi(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2] = {nullptr, nullptr};
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) {
    return MakeString(env, ErrorJson("无法读取桥接参数"));
  }
  std::vector<std::string> args;
  std::string stdinText;
  std::string error;
  if (!ParseCoreArgs(env, argc, argv, &args, &stdinText, &error)) {
    return MakeString(env, ErrorJson(error));
  }
  return MakeString(env, RunCore(args, stdinText));
}

struct AsyncCoreTask {
  std::vector<std::string> args;
  std::string stdinText;
  std::string result;
  napi_deferred deferred = nullptr;
  napi_async_work work = nullptr;
};

void ExecuteAsync(napi_env /*env*/, void* data) {
  auto* task = static_cast<AsyncCoreTask*>(data);
  task->result = RunCore(task->args, task->stdinText);
}

void CompleteAsync(napi_env env, napi_status status, void* data) {
  auto* task = static_cast<AsyncCoreTask*>(data);
  std::string result = status == napi_ok ? task->result : ErrorJson("异步任务已取消或执行失败");
  napi_value value = MakeString(env, result);
  if (value == nullptr) {
    napi_value undefined = nullptr;
    napi_get_undefined(env, &undefined);
    napi_reject_deferred(env, task->deferred, undefined);
  } else if (status == napi_ok) {
    napi_resolve_deferred(env, task->deferred, value);
  } else {
    napi_reject_deferred(env, task->deferred, value);
  }
  napi_delete_async_work(env, task->work);
  delete task;
}

napi_value RunCoreAsyncNapi(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2] = {nullptr, nullptr};
  napi_deferred deferred = nullptr;
  napi_value promise = nullptr;
  if (napi_create_promise(env, &deferred, &promise) != napi_ok || promise == nullptr) {
    return MakeString(env, ErrorJson("创建 Promise 失败"));
  }
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) {
    napi_value msg = MakeString(env, ErrorJson("无法读取桥接参数"));
    napi_reject_deferred(env, deferred, msg);
    return promise;
  }
  auto* task = new AsyncCoreTask();
  std::string error;
  if (!ParseCoreArgs(env, argc, argv, &task->args, &task->stdinText, &error)) {
    napi_value msg = MakeString(env, ErrorJson(error));
    napi_reject_deferred(env, deferred, msg);
    delete task;
    return promise;
  }
  task->deferred = deferred;
  napi_value resourceName = MakeString(env, "tsgcore.runAsync");
  if (napi_create_async_work(env, nullptr, resourceName, ExecuteAsync, CompleteAsync, task, &task->work) != napi_ok) {
    napi_value msg = MakeString(env, ErrorJson("创建异步任务失败"));
    napi_reject_deferred(env, deferred, msg);
    delete task;
    return promise;
  }
  if (napi_queue_async_work(env, task->work) != napi_ok) {
    napi_delete_async_work(env, task->work);
    napi_value msg = MakeString(env, ErrorJson("排队异步任务失败"));
    napi_reject_deferred(env, deferred, msg);
    delete task;
    return promise;
  }
  return promise;
}

napi_value Init(napi_env env, napi_value exports) {
  std::signal(SIGPIPE, SIG_IGN);
  napi_property_descriptor desc[] = {
      {"run", nullptr, RunCoreNapi, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"runAsync", nullptr, RunCoreAsyncNapi, nullptr, nullptr, nullptr, napi_default, nullptr},
  };
  napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);
  return exports;
}

}  // namespace

// 字段顺序与 napi/native_api.h 中 napi_module 定义一致（C++17 不使用具名初始化）。
static napi_module tsgCoreModule = {
    1,
    0,
    nullptr,
    Init,
    "tsgcore",
    nullptr,
    {0},
};

extern "C" __attribute__((constructor)) void RegisterTsgCoreModule(void) {
  napi_module_register(&tsgCoreModule);
}