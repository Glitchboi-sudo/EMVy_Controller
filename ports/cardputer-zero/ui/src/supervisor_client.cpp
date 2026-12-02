#include "supervisor_client.h"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>

std::string SupervisorClient::socket_path() {
    const char* xdg = std::getenv("XDG_RUNTIME_DIR");
    std::string dir;
    if (xdg && *xdg) {
        dir = std::string(xdg) + "/emvy-zero";
    } else {
        dir = "/tmp/emvy-zero-" + std::to_string(getuid());
    }
    return dir + "/supervisor.sock";
}

SupervisorClient::~SupervisorClient() { close_fd(); }

void SupervisorClient::close_fd() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    buf_.clear();
}

bool SupervisorClient::ensure_connected() {
    if (fd_ >= 0) return true;
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return false;

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const std::string path = socket_path();
    if (path.size() >= sizeof(addr.sun_path)) {
        ::close(fd);
        return false;
    }
    std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);

    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return false;
    }
    // connect en AF_UNIX local es inmediato; poll() usa recv no bloqueante
    // para nunca colgar el bucle LVGL.
    fd_ = fd;
    return true;
}

bool SupervisorClient::send_intent(const std::string& json_line) {
    if (!ensure_connected()) return false;
    std::string out = json_line;
    out.push_back('\n');
    size_t off = 0;
    while (off < out.size()) {
        ssize_t n = ::send(fd_, out.data() + off, out.size() - off, MSG_NOSIGNAL);
        if (n > 0) {
            off += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            close_fd();
            return false;
        }
    }
    return true;
}

void SupervisorClient::poll(const LineHandler& on_line) {
    if (fd_ < 0) {
        ensure_connected();
        return;
    }
    char tmp[4096];
    for (;;) {
        ssize_t n = ::recv(fd_, tmp, sizeof(tmp), MSG_DONTWAIT);
        if (n > 0) {
            buf_.append(tmp, static_cast<size_t>(n));
            continue;
        }
        if (n == 0) {           // el supervisor cerró
            close_fd();
            break;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;   // nada más por ahora
        if (errno == EINTR) continue;
        close_fd();
        break;
    }
    size_t pos;
    while ((pos = buf_.find('\n')) != std::string::npos) {
        std::string line = buf_.substr(0, pos);
        buf_.erase(0, pos + 1);
        if (!line.empty()) on_line(line);
    }
}
