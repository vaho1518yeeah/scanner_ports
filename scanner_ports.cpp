#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdint.h>
#include <cstring>
#include <vector>
#include <thread>
#include <atomic>
#include <mutex>
#include <chrono>

using namespace std;

#pragma comment(lib, "ws2_32.lib")

#pragma pack(push, 1)
struct PortScanResult {
    uint16_t port;
    uint8_t is_open;
    uint32_t latency_ms;
    char banner[256];
};
#pragma pack(pop)


bool check_port(const char* ip, uint16_t port, int timeout, PortScanResult& res) {
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return false;

    u_long mode = 1;
    ioctlsocket(sock, FIONBIO, &mode);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, ip, &addr.sin_addr);

    if (inet_pton(AF_INET, ip, &addr.sin_addr) <= 0) { closesocket(sock); return false; }

    auto start_time = chrono::steady_clock::now();

    connect(sock, (sockaddr*)&addr, sizeof(addr));

    fd_set write_ds, err_ds;
    FD_ZERO(&write_ds);
    FD_ZERO(&err_ds);
    FD_SET(sock, &write_ds);
    FD_SET(sock, &err_ds);

    timeval tv{};
    tv.tv_sec = timeout / 1000;
    tv.tv_usec = (timeout % 1000) * 1000;

    int sel = select(0, nullptr, &write_ds, &err_ds, &tv);
    bool opened = false;

    if (sel > 0 && FD_ISSET(sock, &write_ds) && !FD_ISSET(sock, &err_ds)) {
        int sock_err = 0;
        int len = sizeof(sock_err);
        getsockopt(sock, SOL_SOCKET, SO_ERROR, (char*)&sock_err, &len);
        if (sock_err == 0) {
            opened = true;
        }
    }

    if (opened) {
        auto end_time = chrono::steady_clock::now();
        res.port = port;
        res.is_open = 1;
        res.latency_ms = (uint32_t)chrono::duration_cast<chrono::milliseconds>(end_time - start_time).count();
        memset(res.banner, 0, sizeof(res.banner));

        if (port == 80 || port == 8000 || port == 8080 || port == 8888) {
            const char* http_probe = "HEAD / HTTP/1.0\r\n\r\n";
            send(sock, http_probe, (int)strlen(http_probe), 0);
        }

        fd_set read_ds;
        FD_ZERO(&read_ds);
        FD_SET(sock, &read_ds);
        timeval banner_tv{0, 800000}; // 800 ms

        if (select(0, &read_ds, nullptr, nullptr, &banner_tv) > 0) {
            int bytes = recv(sock, res.banner, sizeof(res.banner) - 1, 0);
            if (bytes > 0) {
                for (int i = 0; i < bytes; ++i) {
                    if (res.banner[i] == '\r' || res.banner[i] == '\n') {
                        res.banner[i] = '\0';
                        break;
                    }
                }
            }
        }

    } else {
        res.port = port;
        res.is_open = 0;
        res.latency_ms = 0;
        memset(res.banner, 0, sizeof(res.banner));
    }

    closesocket(sock);
    return opened;
}

extern "C" __declspec(dllexport) int scan_range (
    const char* ip,
    uint16_t start_port,
    uint16_t end_port,
    int timeout,
    int thread_count,
    PortScanResult* results,
    int max_results
) {
    WSADATA ws;
    if (WSAStartup(MAKEWORD(2, 2), &ws) != 0) return -1;

    atomic<uint32_t> current_port(start_port);
    int found_count = 0;
    mutex result_mutex;

    auto worker = [&]() {
        while (true) {
            uint32_t p = current_port.fetch_add(1);
            if (p > end_port) break;

            PortScanResult res{};
            if (check_port(ip, (uint16_t)p, timeout, res)) {
                lock_guard<mutex> lock(result_mutex);
                if (found_count < max_results) {
                    results[found_count] = res;
                    found_count++;
                }
            }
        }
    };

    vector<thread> workers;
    for (int i = 0; i < thread_count; ++i) {
        workers.emplace_back(worker);
    }

    for (auto& t : workers) {
        t.join();
    }

    WSACleanup();
    return found_count;
}
