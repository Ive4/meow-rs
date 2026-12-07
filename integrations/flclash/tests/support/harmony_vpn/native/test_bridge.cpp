#include <napi/native_api.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <thread>

extern "C" {
char *FlClashRun(const char *);
char *FlClashStartTun(int, const char *);
void FlClashStopTun();
void FlClashStopCore();
void FlClashFree(char *);
}

namespace {
constexpr const char *tun_settings =
    R"({"address":"198.18.21.1/30","dns":"198.18.21.2","mtu":1500,"ipv6":false,"routes":["0.0.0.0/0"]})";
std::thread core;
std::string core_result;
int control_fd = -1;

struct Fd {
    explicit Fd(int fd) : value(fd) {}
    ~Fd() {
        if (value >= 0) close(value);
    }
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
    int value;
};

void require(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}

std::string take_error(char *value) {
    if (!value) return {};
    std::string error(value);
    FlClashFree(value);
    return error;
}

void timeouts(int fd) {
    timeval limit{6, 0};
    require(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) == 0,
            "failed to set socket read timeout");
    require(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit)) == 0,
            "failed to set socket write timeout");
}

void send_all(int fd, const void *data, size_t size) {
    const auto *bytes = static_cast<const char *>(data);
    while (size) {
        const auto sent = send(fd, bytes, size, MSG_NOSIGNAL);
        require(sent > 0, "IPC write failed");
        bytes += sent;
        size -= static_cast<size_t>(sent);
    }
}

void recv_all(int fd, void *data, size_t size) {
    auto *bytes = static_cast<char *>(data);
    while (size) {
        const auto received = recv(fd, bytes, size, 0);
        require(received > 0, "IPC read failed");
        bytes += received;
        size -= static_cast<size_t>(received);
    }
}

std::string frame(int fd) {
    // The fixture builds for the two little-endian OpenHarmony targets.
    uint32_t length = 0;
    recv_all(fd, &length, sizeof(length));
    require(length <= 1024 * 1024, "unexpected IPC frame size");
    std::string contents(length, '\0');
    recv_all(fd, contents.data(), contents.size());
    return contents;
}

void call(int fd, const char *method, const std::string &args, const char *result) {
    const auto id = std::string("\"id\":\"") + method + '"';
    const auto message =
        '{' + id + ",\"method\":\"" + method + "\",\"arguments\":" + args + '}';
    const auto length = static_cast<uint32_t>(message.size());
    send_all(fd, &length, sizeof(length));
    send_all(fd, message.data(), message.size());
    for (int i = 0; i < 64; ++i) {
        const auto reply = frame(fd);
        if (reply.find(id) != std::string::npos) {
            if (reply.find(std::string("\"result\":") + result) == std::string::npos)
                throw std::runtime_error(std::string(method) + " rejected: " + reply);
            return;
        }
    }
    throw std::runtime_error("Core sent no matching response");
}

void stop_core() {
    if (core.joinable()) {
        FlClashStopTun();
        FlClashStopCore();
        core.join();
        if (control_fd >= 0) close(control_fd);
        control_fd = -1;
    }
}

void start_core(int tun_fd, const std::string &home, const std::string &init) {
    require(!core.joinable(), "Core is already running");
    std::ofstream config(home + "/config.yaml");
    config << "mode: rule\nlog-level: info\nrules: [\"DST-PORT,17721,REJECT\", \"MATCH,DIRECT\"]\n";
    config.close();
    require(static_cast<bool>(config), "could not write the test profile");

    Fd server(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    require(server.value >= 0, "could not create IPC listener");
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(bind(server.value, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0,
            "could not bind IPC listener");
    require(listen(server.value, 1) == 0, "could not listen for Core");
    socklen_t len = sizeof(address);
    require(getsockname(server.value, reinterpret_cast<sockaddr *>(&address), &len) == 0,
            "could not identify IPC port");

    std::array<uint8_t, 32> nonce{};
    require(getrandom(nonce.data(), nonce.size(), 0) == static_cast<ssize_t>(nonce.size()),
            "could not generate test IPC nonce");
    const char digits[] = "0123456789abcdef";
    std::string token;
    for (auto byte : nonce) {
        token += digits[byte >> 4];
        token += digits[byte & 15];
    }
    const std::string settings = "{\"address\":\"127.0.0.1:" +
        std::to_string(ntohs(address.sin_port)) + "\",\"token\":\"" + token + "\"}";
    core = std::thread([settings] { core_result = take_error(FlClashRun(settings.c_str())); });

    // Keep the control link alive until stop_core joins the Core. A closed
    // controller connection would stop the engine before the data probes.
    pollfd listener{server.value, POLLIN, 0};
    require(poll(&listener, 1, 8000) == 1, "Core did not connect");
    Fd controller(accept4(server.value, nullptr, nullptr, SOCK_CLOEXEC));
    require(controller.value >= 0, "could not accept Core connection");
    timeouts(controller.value);
    require(frame(controller.value) == token, "Core IPC token did not match");
    call(controller.value, "initClash", init, "true");
    call(controller.value, "setupConfig", R"({"base":null})", "\"\"");
    call(controller.value, "startListener", "null", "true");

    const auto attach = [tun_fd] {
        const auto error = take_error(FlClashStartTun(tun_fd, tun_settings));
        if (!error.empty()) throw std::runtime_error("TUN attach failed: " + error);
    };
    attach();
    FlClashStopTun();
    require(fcntl(tun_fd, F_GETFD) >= 0, "Core consumed the borrowed TUN descriptor");
    attach();

    Fd invalid(open((home + "/invalid-tun").c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600));
    require(invalid.value >= 0, "could not create a regular-file descriptor");
    const auto error = take_error(FlClashStartTun(invalid.value, tun_settings));
    require(!error.empty(), "a regular-file replacement was accepted");
    require(fcntl(invalid.value, F_GETFD) >= 0, "Core consumed the rejected descriptor");
    require(fcntl(tun_fd, F_GETFD) >= 0, "Core consumed the active TUN descriptor");

    // Transfer the controller to the fixture, which owns it until stop.
    control_fd = controller.value;
    controller.value = -1;
}

bool echo(int kind, uint16_t port) {
    Fd fd(socket(AF_INET, kind | SOCK_CLOEXEC, 0));
    if (fd.value < 0) return false;
    timeouts(fd.value);
    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(port);
    require(inet_pton(AF_INET, MEOW_TEST_PEER, &peer.sin_addr) == 1, "bad guest peer");
    if (connect(fd.value, reinterpret_cast<sockaddr *>(&peer), sizeof(peer)) != 0) return false;

    std::string payload = std::string(kind == SOCK_STREAM ? "tcp" : "udp") +
        "-meow-tun-" + std::to_string(getpid());
    payload.resize(512, 'x');
    if (send(fd.value, payload.data(), payload.size(), MSG_NOSIGNAL) !=
        static_cast<ssize_t>(payload.size())) return false;
    std::array<char, 512> reply{};
    size_t used = 0;
    do {
        const auto got = recv(fd.value, reply.data() + used, payload.size() - used, 0);
        if (got <= 0) return false;
        used += static_cast<size_t>(got);
    } while (kind == SOCK_STREAM && used < payload.size());
    return used == payload.size() && std::memcmp(reply.data(), payload.data(), used) == 0;
}

std::string js_string(napi_env env, napi_value arg) {
    size_t len = 0;
    require(napi_get_value_string_utf8(env, arg, nullptr, 0, &len) == napi_ok, "expected string");
    std::string value(len, '\0');
    require(napi_get_value_string_utf8(env, arg, value.data(), len + 1, &len) == napi_ok,
            "could not read string");
    return value;
}

napi_value start(napi_env env, napi_callback_info info) {
    try {
        size_t count = 3;
        napi_value args[3];
        int32_t fd = -1;
        require(napi_get_cb_info(env, info, &count, args, nullptr, nullptr) == napi_ok &&
                count == 3 && napi_get_value_int32(env, args[0], &fd) == napi_ok, "expected fd, home, init");
        start_core(fd, js_string(env, args[1]), js_string(env, args[2]));
    } catch (const std::exception &error) {
        stop_core();
        napi_throw_error(env, nullptr, error.what());
    }
    return nullptr;
}

napi_value stop(napi_env env, napi_callback_info info) {
    size_t count = 1;
    napi_value arg;
    int32_t fd = -1;
    napi_get_cb_info(env, info, &count, &arg, nullptr, nullptr);
    if (count == 1) napi_get_value_int32(env, arg, &fd);
    const bool was_running = core.joinable() && fd >= 0;
    stop_core();
    if (!core_result.empty() || (was_running && fcntl(fd, F_GETFD) < 0)) {
        napi_throw_error(env, nullptr, !core_result.empty() ? core_result.c_str() :
                         "Core shutdown consumed the borrowed descriptor");
        return nullptr;
    }
    napi_value result;
    napi_get_boolean(env, was_running, &result);
    return result;
}

napi_value probe(napi_env env, napi_callback_info info) {
    try {
        size_t count = 1;
        napi_value arg;
        bool through_vpn = false;
        require(napi_get_cb_info(env, info, &count, &arg, nullptr, nullptr) == napi_ok &&
                count == 1 && napi_get_value_bool(env, arg, &through_vpn) == napi_ok,
                "expected VPN status");
        require(echo(SOCK_STREAM, 17720), "TCP echo failed");
        require(echo(SOCK_DGRAM, 17720), "UDP echo failed");
        require(echo(SOCK_STREAM, 17721) != through_vpn, "TCP REJECT route did not match VPN status");
        require(echo(SOCK_DGRAM, 17721) != through_vpn, "UDP REJECT route did not match VPN status");
    } catch (const std::exception &error) {
        napi_throw_error(env, nullptr, error.what());
    }
    return nullptr;
}

napi_value init(napi_env env, napi_value exports) {
    const napi_property_descriptor properties[] = {
        {"start", nullptr, start, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"stop", nullptr, stop, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"probe", nullptr, probe, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, std::size(properties), properties);
    return exports;
}
napi_module module{1, 0, nullptr, init, "meowtunfixture", nullptr, {0}};
}

extern "C" __attribute__((constructor)) void register_meow_tun_fixture() {
    napi_module_register(&module);
}
