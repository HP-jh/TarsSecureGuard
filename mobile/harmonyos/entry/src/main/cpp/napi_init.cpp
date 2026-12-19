#include <napi/native_api.h>

#include <cerrno>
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

std::string RunCore(const std::vector<std::string>& args, const std::string& stdinText) {
  if (args.empty() || args.size() > 32) {
    return ErrorJson("参数数量需在 1–32 之间");
  }
  std::string bin = FindBinary();
  if (bin.empty()) {
    return ErrorJson("未找到 HAP 内解压的 tsg-ohos-core（需要 API 24+ PC/2in1 与 extractNativeLibs）");
  }

  int inPipe[2] = {-1, -1};
  int outPipe[2] = {-1, -1};
  if (pipe(inPipe) != 0 || pipe(outPipe) != 0) {
    if (inPipe[0] >= 0) { close(inPipe[0]); close(inPipe[1]); }
    return ErrorJson("创建管道失败");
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
    close(inPipe[0]); close(inPipe[1]);
    close(outPipe[0]); close(outPipe[1]);
    return ErrorJson("fork 失败");
  }
  if (pid == 0) {
    dup2(inPipe[0], STDIN_FILENO);
    dup2(outPipe[1], STDOUT_FILENO);
    close(inPipe[0]); close(inPipe[1]);
    close(outPipe[0]); close(outPipe[1]);
    execv(bin.c_str(), argv.data());
    _exit(127);
  }

  close(inPipe[0]);
  close(outPipe[1]);
  fcntl(outPipe[0], F_SETFL, O_NONBLOCK);

  size_t written = 0;
  while (written < stdinText.size()) {
    ssize_t n = write(inPipe[1], stdinText.data() + written, stdinText.size() - written);
    if (n > 0) {
      written += static_cast<size_t>(n);
    } else if (n < 0 && errno == EINTR) {
      continue;
    } else {
      break;
    }
  }
  close(inPipe[1]);

  std::string output;
  bool timedOut = false;
  int status = 0;
  bool reaped = false;
  for (int elapsed = 0; elapsed <= kTimeoutMs; elapsed += 20) {
    char buf[4096];
    for (;;) {
      ssize_t n = read(outPipe[0], buf, sizeof(buf));
      if (n > 0) {
        if (output.size() + static_cast<size_t>(n) <= kMaxOutput) {
          output.append(buf, static_cast<size_t>(n));
        }
        continue;
      }
      if (n < 0 && errno == EINTR) {
        continue;
      }
      break;
    }
    pid_t done = waitpid(pid, &status, WNOHANG);
    if (done == pid) {
      reaped = true;
      break;
    }
    if (elapsed >= kTimeoutMs) {
      timedOut = true;
      break;
    }
    struct pollfd pfd;
    pfd.fd = outPipe[0];
    pfd.events = POLLIN;
    pfd.revents = 0;
    poll(&pfd, 1, 20);
  }
  if (timedOut && !reaped) {
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
  }
  // Drain anything left after child exit.
  char buf[4096];
  for (;;) {
    ssize_t n = read(outPipe[0], buf, sizeof(buf));
    if (n > 0) {
      if (output.size() + static_cast<size_t>(n) <= kMaxOutput) {
        output.append(buf, static_cast<size_t>(n));
      }
      continue;
    }
    break;
  }
  close(outPipe[0]);
  if (timedOut) {
    return ErrorJson("执行超时（60 秒）");
  }
  if (output.empty()) {
    if (WIFEXITED(status)) {
      return ErrorJson("子进程无输出，退出码 " + std::to_string(WEXITSTATUS(status)));
    }
    return ErrorJson("子进程异常退出");
  }
  return output;
}

napi_value RunCoreNapi(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2] = {nullptr, nullptr};
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 1) {
    std::string message = ErrorJson("需要参数：args 字符串数组，可选 stdin 字符串");
    napi_value ret = nullptr;
    napi_create_string_utf8(env, message.c_str(), message.size(), &ret);
    return ret;
  }
  bool isArray = false;
  if (napi_is_array(env, argv[0], &isArray) != napi_ok || !isArray) {
    std::string message = ErrorJson("第一个参数必须是字符串数组");
    napi_value ret = nullptr;
    napi_create_string_utf8(env, message.c_str(), message.size(), &ret);
    return ret;
  }
  uint32_t len = 0;
  napi_get_array_length(env, argv[0], &len);
  std::vector<std::string> args;
  args.reserve(len);
  for (uint32_t i = 0; i < len; i++) {
    napi_value item = nullptr;
    std::string str;
    if (napi_get_element(env, argv[0], i, &item) != napi_ok || !GetString(env, item, &str)) {
      std::string message = ErrorJson("args 仅支持字符串元素");
      napi_value ret = nullptr;
      napi_create_string_utf8(env, message.c_str(), message.size(), &ret);
      return ret;
    }
    if (str.find('\0') != std::string::npos) {
      // execv 直接传参，不需要 shell 转义；NUL 会被 C 字符串截断，直接拒绝。
      std::string message = ErrorJson("参数包含非法 NUL 字符");
      napi_value ret = nullptr;
      napi_create_string_utf8(env, message.c_str(), message.size(), &ret);
      return ret;
    }
    args.push_back(str);
  }
  std::string stdinText;
  if (argc >= 2) {
    napi_valuetype type = napi_undefined;
    if (napi_typeof(env, argv[1], &type) == napi_ok && type == napi_string) {
      if (!GetString(env, argv[1], &stdinText)) {
        stdinText.clear();
      }
    }
  }
  std::string result = RunCore(args, stdinText);
  napi_value ret = nullptr;
  napi_create_string_utf8(env, result.c_str(), result.size(), &ret);
  return ret;
}

napi_value Init(napi_env env, napi_value exports) {
  std::signal(SIGPIPE, SIG_IGN);
  napi_property_descriptor desc[] = {
      {"run", nullptr, RunCoreNapi, nullptr, nullptr, nullptr, napi_default, nullptr},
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