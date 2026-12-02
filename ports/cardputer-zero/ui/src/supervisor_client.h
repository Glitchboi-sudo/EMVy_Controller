// supervisor_client — cliente AF_UNIX NDJSON para hablar con emvyd.
// Minimal/no-bloqueante: connect con reintento perezoso, send de un intent por
// línea, poll() trocea los events por '\n' y los pasa al handler. La UI corre el
// handler en su propio hilo LVGL (poll se llama desde el bucle principal).
#pragma once

#include <functional>
#include <string>

class SupervisorClient {
public:
    using LineHandler = std::function<void(const std::string&)>;

    SupervisorClient() = default;
    ~SupervisorClient();

    // Conecta si hace falta (no bloquea de forma prolongada). true si hay socket.
    bool ensure_connected();
    bool connected() const { return fd_ >= 0; }

    // Envía un intent (una línea JSON, sin '\n'; se añade). false si no hay socket.
    bool send_intent(const std::string& json_line);

    // Lee lo disponible (no bloquea) y entrega cada línea completa al handler.
    void poll(const LineHandler& on_line);

    // Ruta del socket: $XDG_RUNTIME_DIR/emvy-zero/supervisor.sock | /tmp/emvy-zero-<uid>/…
    static std::string socket_path();

private:
    void close_fd();
    int fd_ = -1;
    std::string buf_;
};
