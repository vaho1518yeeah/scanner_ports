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

void grab_banner(SOCKET sock, uint16_t port, char* banner, size_t len_banner) {
    if (port == 80 || port == 8000 || port == 8080 || port == 8888) {
            const char* http_probe = "HEAD / HTTP/1.0\r\n\r\n";
            send(sock, http_probe, (int)strlen(http_probe), 0);
        }

    WSAPOLLFD pfd {};
    pfd.fd = sock;
    pfd.events = POLLOUT;

    if (WSAPoll(&pfd, 1, 600) > 0 && (pfd.revents && POLLRDNORM)) {
        int bytes = recv(sock, banner, (int)len_banner - 1, 0);
        if (bytes > 0) {
            for (int i = 0; i < bytes; ++i) {
                if (banner[i] == '\r' || banner[i] == '\n') {
                    banner[i] = '\0';
                    break;
                }
            }
        }
    }
}


void check_port(const char* ip,const vector<uint16_t> port, int timeout, vector<PortScanResult>& batch_open) {
    size_t count = port.size();
    if (count == 0) return;

    vector<WSAPOLLFD> pfds(count);
    vector<chrono::steady_clock::time_point> start_times(count);
    vector<bool> active(count, false);

    sockaddr_in base_addr{};
    base_addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, ip, &base_addr.sin_addr) <= 0) return;

    linger lg {1, 0};
    for (size_t i=0; i < count; i++) {
        SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock == INVALID_SOCKET) {
            pfds[i].fd = INVALID_SOCKET;
            continue; 
        }
    

    u_long mode = 1;
    ioctlsocket(sock, FIONBIO, &mode);

    sockaddr_in addr = base_addr;
    addr.sin_port = htons(port[i]);

    start_times[i] = chrono::steady_clock::now();
    connect(sock, (sockaddr*)&addr, sizeof(addr));
    this_thread::sleep_for(chrono::milliseconds(2));

    pfds[i].fd = sock;
    pfds[i].events = POLLOUT;
    pfds[i].revents = 0;
    active[i] = true;
    }

    auto batch_start = chrono::steady_clock::now();
    int remaing = (int)count;

    while (remaing > 0) {
        int elapsed = (int)chrono::duration_cast<chrono::milliseconds>(
            chrono::steady_clock::now() - batch_start
        ).count();
        int time_left = timeout - elapsed;
        if (time_left <= 0) break;

        int ready = WSAPoll(pfds.data(), (ULONG)count, time_left);
        if (ready <= 0) break;

        for (size_t i = 0; i < count; ++i) {
            if (!active[i] || pfds[i].revents == 0) continue;

            // Если пришёл сигнал записи (успех) или ошибки/сброса (отказ)
            if (pfds[i].revents & (POLLOUT| POLLERR | POLLHUP)) {
                bool is_opened = false;

                if ((pfds[i].revents & POLLOUT) && !(pfds[i].revents & (POLLERR | POLLHUP))) {
                    int sock_err = 0;
                    int len = sizeof(sock_err);
                    sockaddr_in peer{};
                    int peer_len = sizeof(peer);

                    // Контрольная проверка Windows: SO_ERROR == 0 и наличие удалённого пира
                    if (getsockopt(pfds[i].fd, SOL_SOCKET, SO_ERROR, (char*)&sock_err, &len) == 0 &&
                        sock_err == 0 &&
                        getpeername(pfds[i].fd, (sockaddr*)&peer, &peer_len) == 0) {
                        is_opened = true;
                    }
                }

                if (is_opened) {
                    PortScanResult res{};
                    res.port = port[i];
                    res.is_open = 1;
                    res.latency_ms = (uint32_t)chrono::duration_cast<chrono::milliseconds>(
                        chrono::steady_clock::now() - start_times[i]
                    ).count();
                    memset(res.banner, 0, sizeof(res.banner));

                    grab_banner(pfds[i].fd, port[i], res.banner, sizeof(res.banner));
                    batch_open.push_back(res);
                }

                // Сразу закрываем отработанный сокет и исключаем его из следующего WSAPoll
                closesocket(pfds[i].fd);
                pfds[i].fd = INVALID_SOCKET;
                active[i] = false;
                remaing--;
            }
        }
    }

    // 3. Закрываем все оставшиеся сокеты, которые не ответили за timeout (фильтруемые)
    for (size_t i = 0; i < count; ++i) {
        if (active[i] && pfds[i].fd != INVALID_SOCKET) {
            closesocket(pfds[i].fd);
        }
    }
}

extern "C" __declspec(dllexport) int scan_range (
    const char* ip,
    int start_port,
    int end_port,
    int timeout,
    int thread_count,
    PortScanResult* results,
    int max_results
) {
    if (!ip || !results || max_results <= 0 || start_port <= 0 || end_port >  65535 || start_port > end_port) return 0;

    if (thread_count < 1) thread_count = 1;
    if (thread_count > 32) thread_count = 32;

    WSADATA ws;
    if (WSAStartup(MAKEWORD(2, 2), &ws) != 0) return -1;
    
    const int BATCH_SIZE = 64;
    atomic<int> next_port(start_port);
    int found_count = 0;
    mutex result_mutex;

    auto worker = [&]() {
        vector<uint16_t> batch;
        batch.reserve(BATCH_SIZE);
        vector<PortScanResult> batch_open;

        while (true) {
            int batch_start = next_port.fetch_add(BATCH_SIZE);
            if (batch_start > end_port) break;

            int batch_end = batch_start + BATCH_SIZE - 1;
            if (batch_end > end_port) batch_end = end_port;

            batch.clear();
            for (int p = batch_start; p <= batch_end; ++p) {
                batch.push_back((uint16_t)p);
            }

            batch_open.clear();
            check_port(ip, batch, timeout, batch_open);

            if (!batch_open.empty()) {
                lock_guard<mutex> lock(result_mutex);
                for (const auto& item : batch_open) {
                    if (found_count < max_results) {
                        results[found_count] = item;
                        found_count++;
                    }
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
