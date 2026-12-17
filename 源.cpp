#define _CRT_SECURE_NO_WARNINGS
#include <iostream>
#include <string>
#include <thread>
#include <queue>
#include <fstream>
#include <vector>
#include <random>
#include <sstream>
#include <iomanip>
#include <cctype>
#include <cstdio>
#include <unordered_map>
#include <filesystem>
#include <chrono>
#include <ctime>
#include <stdexcept>
#include <mutex>
#include <shared_mutex>
#include <condition_variable>
#include <functional>
#include <atomic>
#include <cstring>

#ifdef _WIN32
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#pragma warning(disable: 4996)
#pragma execution_character_set("utf-8")
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include<conio.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
typedef SOCKET SocketType;
#define CLOSE_SOCKET closesocket
#define INVALID_SOCK INVALID_SOCKET
#define SOCK_ERROR SOCKET_ERROR
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <netdb.h>
#include <errno.h>
typedef int SocketType;
#define CLOSE_SOCKET close
#define INVALID_SOCK (-1)
#define SOCK_ERROR (-1)
#endif

using namespace std;
namespace fs = std::filesystem;

const string ROLE_ADMIN = "admin";
const size_t NORMAL_UPLOAD_LIMIT = 20ULL * 1024 * 1024;
const size_t VIP_UPLOAD_LIMIT = 200ULL * 1024 * 1024;
const size_t MAX_REQUEST_SIZE = 220ULL * 1024 * 1024;
const size_t BUF_SIZE = 4096;
const time_t SESSION_TTL = 3600;
const double GLOBAL_DISK_WATERMARK = 0.90;
const string VIP_KEY = "GEEK-VIP-8888";
const int HTTP_PORT = 8080;
const int PROXY_PORT = 8888;

atomic<bool> isProxyRunning{ false };

bool startsWith(const string& s, const string& p) {
    return s.size() >= p.size() && s.compare(0, p.size(), p) == 0;
}

bool sendAll(SocketType s, const char* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int r = send(s, data + sent, (int)(len - sent), 0);
        if (r <= 0) return false;
        sent += (size_t)r;
    }
    return true;
}

string urlEncode(const string& s) {
    ostringstream oss;
    for (unsigned char c : s) {
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            oss << (char)c;
        }
        else {
            oss << '%' << hex << uppercase << setw(2) << setfill('0') << (int)c;
        }
    }
    return oss.str();
}

string urlDecode(const string& src) {
    string res;
    for (size_t i = 0; i < src.size(); ++i) {
        if (src[i] == '%' && i + 2 < src.size()) {
            unsigned int v = 0;
            (void)sscanf(src.substr(i + 1, 2).c_str(), "%x", &v);
            res += static_cast<char>(v);
            i += 2;
        }
        else if (src[i] == '+') {
            res += ' ';
        }
        else {
            res += src[i];
        }
    }
    return res;
}

string xss_escape(const string& raw) {
    string out;
    for (char ch : raw) {
        switch (ch) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        case '\'': out += "&#39;"; break;
        default: out += ch; break;
        }
    }
    return out;
}

bool check_path_safe(const string& path) {
    if (path.find("../") != string::npos) return false;
    if (path.size() >= 2 && path.substr(0, 2) == "..") return false;
    if (!path.empty() && path[0] == '/') return false;
    return true;
}

bool safeFilename(const string& name) {
    if (name.empty()) return false;
    if (name.find("..") != string::npos) return false;
    if (name.find('/') != string::npos) return false;
#ifdef _WIN32
    if (name.find('\\') != string::npos) return false;
#endif
    return true;
}

string getNowTime() {
    time_t t = time(nullptr);
    tm* lt = localtime(&t);
    char buf[64];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", lt);
    return string(buf);
}

// SHA256（修正了豆包抄错的常量）
string sha256(const string& in) {
    const uint32_t k[] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    auto rotr = [](uint32_t x, int n) { return (x >> n) | (x << (32 - n)); };
    auto ch = [](uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (~x & z); };
    auto maj = [](uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); };
    auto s0 = [&](uint32_t x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); };
    auto s1 = [&](uint32_t x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); };
    auto sig0 = [&](uint32_t x) { return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); };
    auto sig1 = [&](uint32_t x) { return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); };

    vector<uint8_t> msg(in.begin(), in.end());
    uint64_t bitlen = (uint64_t)msg.size() * 8;
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) msg.push_back(0x00);
    for (int i = 7; i >= 0; --i) msg.push_back((uint8_t)((bitlen >> (i * 8)) & 0xff));

    uint32_t h[] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    for (size_t offset = 0; offset < msg.size(); offset += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = ((uint32_t)msg[offset + i * 4] << 24) |
                ((uint32_t)msg[offset + i * 4 + 1] << 16) |
                ((uint32_t)msg[offset + i * 4 + 2] << 8) |
                ((uint32_t)msg[offset + i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i)
            w[i] = sig1(w[i - 2]) + w[i - 7] + sig0(w[i - 15]) + w[i - 16];

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t t1 = hh + s1(e) + ch(e, f, g) + k[i] + w[i];
            uint32_t t2 = s0(a) + maj(a, b, c);
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    stringstream ss;
    for (int i = 0; i < 8; ++i)
        ss << hex << setw(8) << setfill('0') << h[i];
    return ss.str();
}

class ThreadPool {
public:
    explicit ThreadPool(size_t n) {
        for (size_t i = 0; i < n; ++i) {
            workers.emplace_back([this]() {
                while (true) {
                    function<void()> job;
                    {
                        unique_lock<mutex> lk(mtx);
                        cv.wait(lk, [this]() { return !running || !tasks.empty(); });
                        if (!running && tasks.empty()) return;
                        job = move(tasks.front());
                        tasks.pop();
                    }
                    try { job(); }
                    catch (...) {}
                }
                });
        }
    }
    ~ThreadPool() { stop(); }
    void submit(function<void()> task) {
        lock_guard<mutex> lk(mtx);
        if (!running) return;
        tasks.push(move(task));
        cv.notify_one();
    }
    void stop() {
        lock_guard<mutex> lk(mtx);
        if (!running) return;
        running = false;
        cv.notify_all();
        for (auto& t : workers) if (t.joinable()) t.join();
    }
private:
    vector<thread> workers;
    queue<function<void()>> tasks;
    mutex mtx;
    condition_variable cv;
    bool running = true;
};

class Honeypot {
public:
    void hit(const string& ip) {
        lock_guard<mutex> lk(mtx);
        ip_counter[ip]++;
    }
    bool is_suspicious(const string& ip) {
        lock_guard<mutex> lk(mtx);
        auto it = ip_counter.find(ip);
        return it != ip_counter.end() && it->second >= 3;
    }
    bool is_honeypot_path(const string& path) {
        static const vector<string> trap = {
            "/admin.php", "/wp-admin", "/phpmyadmin", "/shell.php", "/config.php", "/.env"
        };
        for (auto& s : trap) if (path == s) return true;
        return false;
    }
private:
    mutex mtx;
    unordered_map<string, int> ip_counter;
};

struct User {
    int uid;
    string username;
    string role;
    string pass_hash;
    string salt;
    int64_t quota;
    int64_t used;
    bool vip = false;
};

struct Session {
    int uid;
    time_t expire;
};

struct HoneypotLog {
    string time;
    string ip;
    string path;
};

struct LoginLog {
    string time;
    string ip;
    string username;
    bool success;
};

class AuthSystem {
public:
    bool verify_session(const string& sid, int& out_uid, string& out_role, bool& out_vip) {
        shared_lock<shared_mutex> lk(rw_lock);
        auto it = sessions.find(sid);
        if (it == sessions.end()) return false;
        time_t now = time(nullptr);
        if (it->second.expire < now) return false;
        out_uid = it->second.uid;
        auto u = users.find(out_uid);
        if (u == users.end()) return false;
        out_role = u->second.role;
        out_vip = u->second.vip;
        return true;
    }

    bool set_password(int target_uid, int op_uid, const string& raw_pwd) {
        unique_lock<shared_mutex> lk(rw_lock);
        auto op = users.find(op_uid);
        if (op == users.end()) return false;
        if (op->second.role != ROLE_ADMIN && op_uid != target_uid) return false;
        auto t = users.find(target_uid);
        if (t == users.end()) return false;
        string salt = generate_salt();
        t->second.salt = salt;
        t->second.pass_hash = sha256(raw_pwd + salt);
        return true;
    }

    bool check_password(int uid, const string& raw) {
        shared_lock<shared_mutex> lk(rw_lock);
        auto it = users.find(uid);
        if (it == users.end()) return false;
        return sha256(raw + it->second.salt) == it->second.pass_hash;
    }

    bool can_upload(int uid, int64_t file_size) {
        if (!global_disk_ok()) return false;
        shared_lock<shared_mutex> lk(rw_lock);
        auto it = users.find(uid);
        if (it == users.end()) return false;
        bool isVip = it->second.vip || it->second.role == ROLE_ADMIN;
        int64_t limit = isVip ? (int64_t)VIP_UPLOAD_LIMIT : (int64_t)NORMAL_UPLOAD_LIMIT;
        return (it->second.used + file_size) <= limit;
    }

    bool add_used(int uid, int64_t sz) {
        unique_lock<shared_mutex> lk(rw_lock);
        auto it = users.find(uid);
        if (it == users.end()) return false;
        it->second.used += sz;
        return true;
    }

    bool sub_used(int uid, int64_t sz) {
        unique_lock<shared_mutex> lk(rw_lock);
        auto it = users.find(uid);
        if (it == users.end()) return false;
        it->second.used -= sz;
        if (it->second.used < 0) it->second.used = 0;
        return true;
    }
    bool has_user(int uid) {
        shared_lock<shared_mutex> lk(rw_lock);
        return users.count(uid) > 0;
    }

    bool create_user(int uid, const string& name, const string& raw_pwd, const string& role, int64_t quota) {
        unique_lock<shared_mutex> lk(rw_lock);
        if (users.count(uid)) return false;
        string salt = generate_salt();
        string h = sha256(raw_pwd + salt);
        users[uid] = { uid, name, role, h, salt, quota, 0, role == ROLE_ADMIN };
        return true;
    }

    string create_session(int uid) {
        unique_lock<shared_mutex> lk(rw_lock);
        auto it = users.find(uid);
        if (it == users.end()) return "";
        string sid = random_sid();
        sessions[sid] = { uid, time(nullptr) + SESSION_TTL };
        return sid;
    }

    bool redeem_vip(int uid, const string& key) {
        if (key != VIP_KEY) return false;
        unique_lock<shared_mutex> lk(rw_lock);
        auto it = users.find(uid);
        if (it == users.end()) return false;
        it->second.vip = true;
        return true;
    }

    string get_username(int uid) {
        shared_lock<shared_mutex> lk(rw_lock);
        auto it = users.find(uid);
        return it == users.end() ? "" : it->second.username;
    }

private:
    shared_mutex rw_lock;
    unordered_map<int, User> users;
    unordered_map<string, Session> sessions;

    string generate_salt() {
        string s;
        static mt19937 rng(random_device{}());
        const char tbl[] = "0123456789abcdefghijklmnopqrstuvwxyz";
        uniform_int_distribution<> dis(0, 35);
        for (int i = 0; i < 16; ++i) s += tbl[dis(rng)];
        return s;
    }

    string random_sid() {
        stringstream ss;
        static mt19937 rng(random_device{}());
        uniform_int_distribution<> dis(0, 255);
        for (int i = 0; i < 16; ++i)
            ss << hex << setw(2) << setfill('0') << dis(rng);
        return ss.str();
    }

    bool global_disk_ok() {
        try {
            auto sp = fs::space(".");
            if (sp.capacity == 0) return true;
            double used = double(sp.capacity - sp.free) / double(sp.capacity);
            return used < GLOBAL_DISK_WATERMARK;
        }
        catch (...) {
            return true;
        }
    }
};

ThreadPool pool(8);
Honeypot hp;
AuthSystem auth;
mutex log_mtx;
vector<HoneypotLog> honey_logs;
vector<LoginLog> login_logs;

string getPeerIp(SocketType fd) {
    sockaddr_storage ss{};
#ifdef _WIN32
    int len = sizeof(ss);
#else
    socklen_t len = sizeof(ss);
#endif
    if (getpeername(fd, (sockaddr*)&ss, &len) != 0) return "unknown";
    char buf[INET6_ADDRSTRLEN]{};
    if (ss.ss_family == AF_INET)
        inet_ntop(AF_INET, &((sockaddr_in*)&ss)->sin_addr, buf, sizeof(buf));
    else if (ss.ss_family == AF_INET6)
        inet_ntop(AF_INET6, &((sockaddr_in6*)&ss)->sin6_addr, buf, sizeof(buf));
    return string(buf);
}

string fetchWeather(const string& city) {
    hostent* host = gethostbyname("wttr.in");
    if (!host) return "DNS Failed";
    SocketType sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == INVALID_SOCK) return "Connect Failed";
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(80);
    memcpy(&addr.sin_addr.s_addr, host->h_addr_list[0], host->h_length);
#ifdef _WIN32
    DWORD tv = 4000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&tv, sizeof(tv));
#else
    timeval tv{ 4, 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
    if (connect(sock, (sockaddr*)&addr, sizeof(addr)) == SOCK_ERROR) {
        CLOSE_SOCKET(sock);
        return "Connect Failed";
    }
    string req = "GET /" + urlEncode(city) + "?format=3 HTTP/1.1\r\nHost: wttr.in\r\nConnection: close\r\n\r\n";
    sendAll(sock, req.c_str(), req.size());
    string resp;
    char buf[BUF_SIZE];
    int r;
    while ((r = recv(sock, buf, BUF_SIZE, 0)) > 0) resp.append(buf, r);
    CLOSE_SOCKET(sock);
    auto p = resp.find("\r\n\r\n");
    if (p == string::npos) return "Parse Failed";
    return resp.substr(p + 4);
}

void forwardData(SocketType src, SocketType dest) {
    char buf[BUF_SIZE];
    while (true) {
        int r = recv(src, buf, BUF_SIZE, 0);
        if (r <= 0) break;
        if (!sendAll(dest, buf, r)) break;
    }
#ifdef _WIN32
    shutdown(src, SD_BOTH);
    shutdown(dest, SD_BOTH);
#else
    shutdown(src, SHUT_RDWR);
    shutdown(dest, SHUT_RDWR);
#endif
}

void runProxyServer() {
    SocketType listenFd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenFd == INVALID_SOCK) {
        isProxyRunning = false;
        return;
    }
    int opt = 1;
    setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PROXY_PORT);
    addr.sin_addr.s_addr = INADDR_ANY;
    if (::bind(listenFd, (sockaddr*)&addr, sizeof(addr)) != 0) {
        CLOSE_SOCKET(listenFd);
        isProxyRunning = false;
        return;
    }
    listen(listenFd, 128);
    cout << "Proxy running on " << PROXY_PORT << "\n";

    while (isProxyRunning) {
        SocketType client = accept(listenFd, nullptr, nullptr);
        if (client == INVALID_SOCK) continue;
        thread([client]() {
            char buf[BUF_SIZE];
            int r = recv(client, buf, BUF_SIZE, 0);
            if (r <= 0) { CLOSE_SOCKET(client); return; }
            string req(buf, r);

            if (startsWith(req, "CONNECT")) {
                auto sp = req.find(' ');
                auto ep = req.find(' ', sp + 1);
                if (sp == string::npos || ep == string::npos) { CLOSE_SOCKET(client); return; }
                string hostPort = req.substr(sp + 1, ep - sp - 1);
                auto colon = hostPort.find(':');
                if (colon == string::npos) { CLOSE_SOCKET(client); return; }
                string host = hostPort.substr(0, colon);
                int port = 443;
                try { port = stoi(hostPort.substr(colon + 1)); }
                catch (...) { CLOSE_SOCKET(client); return; }

                hostent* he = gethostbyname(host.c_str());
                if (!he) { CLOSE_SOCKET(client); return; }
                SocketType remote = socket(AF_INET, SOCK_STREAM, 0);
                sockaddr_in ra{};
                ra.sin_family = AF_INET;
                ra.sin_port = htons(port);
                memcpy(&ra.sin_addr, he->h_addr_list[0], he->h_length);
                if (connect(remote, (sockaddr*)&ra, sizeof(ra)) == SOCK_ERROR) {
                    CLOSE_SOCKET(remote);
                    CLOSE_SOCKET(client);
                    return;
                }
                string ok = "HTTP/1.1 200 Connection established\r\n\r\n";
                sendAll(client, ok.c_str(), ok.size());
                thread t1(forwardData, client, remote);
                thread t2(forwardData, remote, client);
                t1.join(); t2.join();
                CLOSE_SOCKET(remote);
            }
            else {
                auto hpPos = req.find("Host: ");
                if (hpPos != string::npos) {
                    size_t e = req.find("\r\n", hpPos);
                    if (e == string::npos) e = req.size();
                    string hostPort = req.substr(hpPos + 6, e - (hpPos + 6));
                    string host = hostPort;
                    int port = 80;
                    auto colon = hostPort.find(':');
                    if (colon != string::npos) {
                        host = hostPort.substr(0, colon);
                        try { port = stoi(hostPort.substr(colon + 1)); }
                        catch (...) {}
                    }
                    hostent* he = gethostbyname(host.c_str());
                    if (he) {
                        SocketType remote = socket(AF_INET, SOCK_STREAM, 0);
                        sockaddr_in ra{};
                        ra.sin_family = AF_INET;
                        ra.sin_port = htons(port);
                        memcpy(&ra.sin_addr, he->h_addr_list[0], he->h_length);
                        if (connect(remote, (sockaddr*)&ra, sizeof(ra)) != SOCK_ERROR) {
                            sendAll(remote, buf, r);
                            thread t1(forwardData, client, remote);
                            thread t2(forwardData, remote, client);
                            t1.join(); t2.join();
                        }
                        CLOSE_SOCKET(remote);
                    }
                }
            }
            CLOSE_SOCKET(client);
            }).detach();
    }
    CLOSE_SOCKET(listenFd);
}

string getCookieValue(const string& req, const string& key) {
    auto p = req.find("Cookie: ");
    if (p == string::npos) return "";
    string cookie = req.substr(p + 8);
    p = cookie.find("\r\n");
    if (p != string::npos) cookie = cookie.substr(0, p);
    string k = key + "=";
    auto pos = cookie.find(k);
    if (pos == string::npos) return "";
    string v = cookie.substr(pos + k.size());
    auto sc = v.find(";");
    if (sc != string::npos) v = v.substr(0, sc);
    return v;
}

string getPostForm(const string& req, const string& key) {
    auto hEnd = req.find("\r\n\r\n");
    if (hEnd == string::npos) return "";
    string body = req.substr(hEnd + 4);
    string k = key + "=";
    size_t pos = 0;
    while ((pos = body.find(k, pos)) != string::npos) {
        if (pos == 0 || body[pos - 1] == '&') {
            size_t vStart = pos + k.size();
            size_t vEnd = body.find('&', vStart);
            if (vEnd == string::npos) vEnd = body.size();
            return urlDecode(body.substr(vStart, vEnd - vStart));
        }
        pos += k.size();
    }
    return "";
}

string getWebPage(const string& user, bool vip, int loginUid) {
    string status = user.empty() ? "未登录 (游客)" : ("已登录: " + xss_escape(user));
    string vipText = vip ? "VIP (200MB上限)" : "普通用户 (20MB上限)";
    stringstream html;

    html << R"HTML(<!DOCTYPE html><html><head><meta charset="utf-8"><title>Geek Cloud</title>
<style>
:root{--bg:#0f172a;--side:#1e293b;--text:#f8fafc;--muted:#94a3b8;--accent:#3b82f6;--accent-hover:#2563eb;--border:#334155;}
*{box-sizing:border-box;margin:0;padding:0;}
body{display:flex;height:100vh;background:var(--bg);color:var(--text);font-family:system-ui,sans-serif;}
.sidebar{width:260px;background:var(--side);border-right:1px solid var(--border);padding:20px;display:flex;flex-direction:column;}
.sidebar h2{text-align:center;margin-bottom:16px;font-size:20px;letter-spacing:1px;}
.status-box{background:rgba(255,255,255,0.08);border-radius:8px;padding:12px;font-size:13px;margin-bottom:20px;border:1px solid var(--border);}
.menu-btn{width:100%;padding:12px 15px;margin-bottom:8px;background:transparent;border:none;color:var(--muted);text-align:left;border-radius:6px;font-size:15px;font-weight:500;cursor:pointer;transition:0.2s;}
.menu-btn:hover{background:rgba(255,255,255,0.05);color:var(--text);}
.menu-btn.active{background:var(--accent);color:white;}
.content{flex:1;padding:40px;overflow-y:auto;}
.panel{display:none;animation:fade 0.3s ease;}
.panel.active{display:block;}
@keyframes fade{from{opacity:0;transform:translateY(5px);}to{opacity:1;transform:translateY(0);}}
h1{font-size:24px;border-bottom:1px solid var(--border);padding-bottom:15px;margin-bottom:25px;color:#fff;}
h3{font-size:18px;color:#e2e8f0;margin-bottom:12px;}
input,button.action-btn{background:rgba(255,255,255,0.08);border:1px solid var(--border);color:var(--text);padding:12px;border-radius:6px;font-size:14px;width:100%;margin-bottom:15px;font-family:inherit;}
button.action-btn{background:var(--accent);border:none;cursor:pointer;font-weight:600;transition:0.2s;}
button.action-btn:hover{background:var(--accent-hover);}
.result-box{margin-top:20px;padding:15px;border:1px solid var(--border);background:rgba(255,255,255,0.06);border-radius:6px;font-family:monospace;font-size:14px;color:#a7f3d0;min-height:80px;white-space:pre-wrap;}
table{width:100%;border-collapse:collapse;margin-top:10px;}
th,td{padding:12px 15px;text-align:left;border-bottom:1px solid var(--border);}
th{color:var(--muted);text-transform:uppercase;font-size:13px;letter-spacing:0.5px;}
tr:hover{background:rgba(255,255,255,0.02);}
a{color:#60a5fa;text-decoration:none;margin-right:12px;cursor:pointer;}
input[type="file"]::file-selector-button{background:rgba(255,255,255,0.1);border:1px solid var(--border);color:white;padding:8px 12px;border-radius:4px;margin-right:15px;cursor:pointer;}
#previewModal{display:none;position:fixed;inset:0;background:rgba(0,0,0,0.85);z-index:999;align-items:center;justify-content:center;flex-direction:column;}
#previewModal img{max-width:90%;max-height:90%;box-shadow:0 0 20px rgba(0,0,0,0.5);}
#previewModal span{position:absolute;top:20px;right:20px;color:white;font-size:40px;cursor:pointer;}
</style></head><body>
<div class="sidebar">
    <h2>Geek Cloud</h2>
    <div class="status-box">)HTML" << status << "<br><br>" << vipText << R"HTML(</div>
    <button class="menu-btn active" onclick="showPanel('file', this)">文件中心</button>
    <button class="menu-btn" onclick="showPanel('share', this)">发送文件</button>
    <button class="menu-btn" onclick="showPanel('proxy', this)">代理服务</button>
    <button class="menu-btn" onclick="showPanel('weather', this)">天气查询</button>
    <button class="menu-btn" onclick="showPanel('login', this)">管理员登录</button>
    <button class="menu-btn" onclick="showPanel('vip', this)">VIP激活</button>)HTML";

    if (loginUid == 1) {
        html << R"HTML(<button class="menu-btn" onclick="showPanel('admin', this)">管理员后台</button>)HTML";
    }

    html << R"HTML(</div>
<div class="content">
    <div id="file" class="panel active">
        <h1>文件中心</h1>
        <form action="/upload" method="POST" enctype="multipart/form-data">
            <h3>上传图片</h3>
            <input type="file" name="file" accept="image/png,image/jpeg">
            <button class="action-btn" type="submit">上传</button>
        </form>
        <h3>文件列表</h3>
        <table><tr><th>文件名</th><th>大小</th><th>操作</th></tr>)HTML";

    try {
        for (auto& entry : fs::directory_iterator(".")) {
            if (!entry.is_regular_file()) continue;
            string fn = entry.path().filename().string();
            string low = fn;
            for (auto& c : low) c = (char)tolower((unsigned char)c);
            if (low.find(".png") == string::npos && low.find(".jpg") == string::npos && low.find(".jpeg") == string::npos)
                continue;
            auto sz = fs::file_size(entry.path()) / 1024;
            string safe = xss_escape(fn);
            string enc = urlEncode(fn);
            html << "<tr><td><a href='javascript:void(0)' data-fn=\"" << safe << "\" onclick='preview(this.dataset.fn)'>" << safe << "</a></td>"
                << "<td>" << sz << " KB</td><td>"
                << "<a href='/download?file=" << enc << "'>下载</a>"
                << "<a href='javascript:void(0)' data-fn=\"" << safe << "\" onclick='renameFile(this.dataset.fn)'>重命名</a>"
                << "<a href='javascript:void(0)' data-fn=\"" << safe << "\" onclick='delFile(this.dataset.fn)'>删除</a>"
                << "</td></tr>";
        }
    }
    catch (...) {}

    html << R"HTML(</table>
    </div>
    <div id="share" class="panel"><h1>发送文件</h1><input id="shareFile" placeholder="文件名"><input id="shareIp" placeholder="目标IP"><button class="action-btn" onclick="doShare()">发送</button><div class="result-box" id="shareRes">等待发送</div></div>
    <div id="proxy" class="panel"><h1>代理服务器</h1><p>端口 8888</p><button class="action-btn" onclick="startProxy()">启动代理</button><div class="result-box" id="proxyRes">等待启动</div></div>
    <div id="weather" class="panel"><h1>天气查询</h1><input id="city" placeholder="城市英文名称，如 changsha"><button class="action-btn" onclick="getWeather()">查询</button><div class="result-box" id="weatherRes"></div></div>
    <div id="login" class="panel"><h1>登录</h1><input id="uname" placeholder="用户名 admin"><input id="pwd" placeholder="密码" type="password"><button class="action-btn" onclick="doLogin()">登录</button><div class="result-box" id="loginRes"></div></div>
    <div id="vip" class="panel"><h1>VIP 激活</h1><input id="vipKey" placeholder="激活码"><button class="action-btn" onclick="doRedeem()">激活</button><div class="result-box" id="vipRes"></div></div>
    <div id="admin" class="panel"><h1>管理员后台</h1><button class="action-btn" onclick="loadAdminLogs()">刷新日志</button><div class="result-box" id="adminLogs">等待加载...</div></div>
</div>
<div id="previewModal"><span onclick="closePreview()">&times;</span><img id="previewImg"></div>
<script>
function showPanel(id, btn) {
    document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));
    document.getElementById(id).classList.add('active');
    document.querySelectorAll('.menu-btn').forEach(b=>b.classList.remove('active'));
    if(btn) btn.classList.add('active');
}
function preview(fn){document.getElementById('previewImg').src='/preview?file='+encodeURIComponent(fn);document.getElementById('previewModal').style.display='flex';}
function closePreview(){document.getElementById('previewModal').style.display='none';}
function getWeather(){fetch('/api/weather?city='+encodeURIComponent(document.getElementById('city').value)).then(r=>r.text()).then(d=>document.getElementById('weatherRes').innerText=d);}
function doLogin(){fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'user='+encodeURIComponent(document.getElementById('uname').value)+'&pass='+encodeURIComponent(document.getElementById('pwd').value)}).then(r=>r.text()).then(d=>{document.getElementById('loginRes').innerText=d;if(d.includes('成功'))setTimeout(()=>location.reload(),300);});}
function doRedeem(){fetch('/api/redeem',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'key='+encodeURIComponent(document.getElementById('vipKey').value)}).then(r=>r.text()).then(d=>{document.getElementById('vipRes').innerText=d;if(d.includes('成功'))setTimeout(()=>location.reload(),300);});}
function doShare(){fetch('/api/send?file='+encodeURIComponent(document.getElementById('shareFile').value)+'&ip='+encodeURIComponent(document.getElementById('shareIp').value)).then(r=>r.text()).then(d=>document.getElementById('shareRes').innerText=d);}
function startProxy(){fetch('/api/proxy/start').then(r=>r.text()).then(d=>document.getElementById('proxyRes').innerText=d);}
function delFile(fn){if(confirm("删除 "+fn))fetch('/api/delete?file='+encodeURIComponent(fn)).then(r=>r.text()).then(d=>{if(d.includes('OK'))location.reload();else alert(d);});}
function renameFile(old){let n=prompt("新文件名",old);if(n)fetch('/api/rename?old='+encodeURIComponent(old)+'&new='+encodeURIComponent(n)).then(r=>r.text()).then(d=>{if(d.includes('OK'))location.reload();else alert(d);});}
function loadAdminLogs(){fetch('/api/admin/logs').then(r=>r.text()).then(d=>document.getElementById('adminLogs').innerText=d);}
</script></body></html>)HTML";

    return html.str();
}

void handleClient(SocketType client) {
#ifdef _WIN32
    DWORD tv = 5000;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (char*)&tv, sizeof(tv));
#else
    timeval tv{ 5, 0 };
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    string ip = getPeerIp(client);
    string req;
    char buf[BUF_SIZE];
    size_t headerEnd = string::npos;
    size_t contentLength = 0;

    while (true) {
        int r = recv(client, buf, BUF_SIZE, 0);
        if (r <= 0) break;
        req.append(buf, r);

        if (headerEnd == string::npos) {
            headerEnd = req.find("\r\n\r\n");
            if (headerEnd != string::npos) {
                string head = req.substr(0, headerEnd);
                size_t pos = head.find("Content-Length:");
                if (pos == string::npos) pos = head.find("content-length:");
                if (pos != string::npos) {
                    size_t end = head.find("\r\n", pos);
                    if (end == string::npos) end = head.size();
                    string val = head.substr(pos + 15, end - (pos + 15));
                    while (!val.empty() && isspace((unsigned char)val.front())) val.erase(val.begin());
                    while (!val.empty() && isspace((unsigned char)val.back())) val.pop_back();
                    try { contentLength = stoull(val); }
                    catch (...) {}
                }
                if (contentLength > MAX_REQUEST_SIZE) {
                    string res = "HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\n\r\n";
                    sendAll(client, res.c_str(), res.size());
                    CLOSE_SOCKET(client);
                    return;
                }
            }
        }
        if (headerEnd != string::npos && req.size() >= headerEnd + 4 + contentLength)
            break;
    }

    if (req.empty() || headerEnd == string::npos) {
        CLOSE_SOCKET(client);
        return;
    }

    string path;
    auto sp = req.find(' ');
    auto ep = (sp == string::npos) ? string::npos : req.find(' ', sp + 1);
    if (sp != string::npos && ep != string::npos)
        path = req.substr(sp + 1, ep - sp - 1);

    if (hp.is_suspicious(ip)) {
        string res = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\nBlocked";
        sendAll(client, res.c_str(), res.size());
        CLOSE_SOCKET(client);
        return;
    }
    if (hp.is_honeypot_path(path)) {
        hp.hit(ip);
        {
            lock_guard<mutex> lk(log_mtx);
            honey_logs.push_back({ getNowTime(), ip, path });
        }
        string res = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\nTrap";
        sendAll(client, res.c_str(), res.size());
        CLOSE_SOCKET(client);
        return;
    }

    string sid = getCookieValue(req, "session_id");
    int loginUid = -1;
    string loginRole;
    bool loginVip = false;
    if (!sid.empty())
        auth.verify_session(sid, loginUid, loginRole, loginVip);

    bool isVipCookie = (getCookieValue(req, "is_vip") == "true");
    bool effectiveVip = loginVip || isVipCookie || (loginRole == ROLE_ADMIN);

    auto sendResp = [&](const string& resp) {
        sendAll(client, resp.c_str(), resp.size());
        };

    if (path == "/") {
        string username = loginUid == -1 ? "" : auth.get_username(loginUid);
        string html = getWebPage(username, effectiveVip, loginUid);
        string res = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n" + html;
        sendResp(res);
    }
    else if (startsWith(path, "/preview?file=")) {
        string fn = urlDecode(path.substr(string("/preview?file=").size()));
        if (!safeFilename(fn) || !check_path_safe(fn) || !fs::exists(fn)) {
            sendResp("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
            CLOSE_SOCKET(client);
            return;
        }
        ifstream f(fn, ios::binary);
        f.seekg(0, ios::end);
        streamsize sz = f.tellg();
        if (sz < 0) { sendResp("HTTP/1.1 500\r\n\r\n"); CLOSE_SOCKET(client); return; }
        size_t fileLen = (size_t)sz;
        f.seekg(0);
        string ctype = (fn.find(".png") != string::npos || fn.find(".PNG") != string::npos) ? "image/png" : "image/jpeg";
        string hdr = "HTTP/1.1 200 OK\r\nContent-Type: " + ctype + "\r\nContent-Length: " + to_string(fileLen) + "\r\nConnection: close\r\n\r\n";
        sendResp(hdr);
        char fb[BUF_SIZE];
        while (f.read(fb, BUF_SIZE) || f.gcount() > 0) {
            if (!sendAll(client, fb, (size_t)f.gcount())) break;
        }
    }
    else if (startsWith(path, "/download?file=")) {
        string fn = urlDecode(path.substr(string("/download?file=").size()));
        if (!safeFilename(fn) || !check_path_safe(fn) || !fs::exists(fn)) {
            sendResp("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
            CLOSE_SOCKET(client);
            return;
        }
        ifstream f(fn, ios::binary);
        f.seekg(0, ios::end);
        streamsize sz = f.tellg();
        if (sz < 0) { sendResp("HTTP/1.1 500\r\n\r\n"); CLOSE_SOCKET(client); return; }
        size_t fileLen = (size_t)sz;
        f.seekg(0);
        string hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"" + fn + "\"\r\nContent-Length: " + to_string(fileLen) + "\r\nConnection: close\r\n\r\n";
        sendResp(hdr);
        char fb[BUF_SIZE];
        while (f.read(fb, BUF_SIZE) || f.gcount() > 0) {
            if (!sendAll(client, fb, (size_t)f.gcount())) break;
        }
    }
    else if (path == "/admin") {
        if (loginUid != 1) {
            sendResp("HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n");
            CLOSE_SOCKET(client);
            return;
        }
        string page = "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Admin</title></head><body><h1>管理员后台</h1></body></html>";
        sendResp("HTTP/1.1 200 OK\r\nContent-Type: text/html;charset=utf-8\r\nConnection: close\r\n\r\n" + page);
    }
    else if (path == "/api/admin/logs") {
        if (loginUid != 1) {
            sendResp("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\nForbidden");
            CLOSE_SOCKET(client);
            return;
        }
        string honeyText, loginText;
        {
            lock_guard<mutex> lk(log_mtx);
            for (auto& l : honey_logs)
                honeyText += l.time + " | " + l.ip + " | " + l.path + "\n";
            for (auto& l : login_logs)
                loginText += l.time + " | " + l.ip + " | " + l.username + " | " + (l.success ? "成功" : "失败") + "\n";
        }
        string out = "=== 蜜罐日志 ===\n" + honeyText + "\n=== 登录日志 ===\n" + loginText;
        sendResp("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n" + out);
    }
    else if (startsWith(path, "/api/delete?file=")) {
        string fn = urlDecode(path.substr(string("/api/delete?file=").size()));
        if (!safeFilename(fn) || !check_path_safe(fn) || !fs::exists(fn)) {
            sendResp("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\nNot exists");
            CLOSE_SOCKET(client);
            return;
        }
        try {
            int64_t sz = (int64_t)fs::file_size(fn);
            fs::remove(fn);
            if (loginUid != -1) auth.sub_used(loginUid, sz);
            sendResp("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nOK");
        }
        catch (...) {
            sendResp("HTTP/1.1 500\r\nConnection: close\r\n\r\nFail");
        }
    }
    else if (startsWith(path, "/api/rename?old=")) {
        size_t oldStart = string("/api/rename?old=").size();
        auto oldEnd = path.find("&new=");
        if (oldEnd == string::npos) {
            sendResp("HTTP/1.1 400\r\nConnection: close\r\n\r\nBad");
            CLOSE_SOCKET(client);
            return;
        }
        string oldN = urlDecode(path.substr(oldStart, oldEnd - oldStart));
        string newN = urlDecode(path.substr(oldEnd + 5));
        if (!safeFilename(oldN) || !safeFilename(newN) || !check_path_safe(oldN) || !check_path_safe(newN)) {
            sendResp("HTTP/1.1 403\r\nConnection: close\r\n\r\nBad");
            CLOSE_SOCKET(client);
            return;
        }
        try {
            fs::rename(oldN, newN);
            sendResp("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nOK");
        }
        catch (...) {
            sendResp("HTTP/1.1 500\r\nConnection: close\r\n\r\nFail");
        }
    }
    else if (path == "/api/login") {
        string user = getPostForm(req, "user");
        string pwd = getPostForm(req, "pass");
        bool ok = (user == "admin" && auth.check_password(1, pwd));
        {
            lock_guard<mutex> lk(log_mtx);
            login_logs.push_back({ getNowTime(), ip, user, ok });
        }
        if (ok) {
            string newSid = auth.create_session(1);
            string res = "HTTP/1.1 200 OK\r\nSet-Cookie: session_id=" + newSid + "; HttpOnly; Path=/\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n登录成功";
            sendResp(res);
        }
        else {
            sendResp("HTTP/1.1 401\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n账号密码错误");
        }
    }
    else if (path == "/api/redeem") {
        string k = getPostForm(req, "key");
        if (loginUid != -1) {
            if (auth.redeem_vip(loginUid, k))
                sendResp("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nVIP激活成功");
            else
                sendResp("HTTP/1.1 400\r\nConnection: close\r\n\r\n激活码错误");
        }
        else {
            if (k == VIP_KEY) {
                sendResp("HTTP/1.1 200 OK\r\nSet-Cookie: is_vip=true; Max-Age=86400; HttpOnly; Path=/\r\nConnection: close\r\n\r\nVIP激活成功");
            }
            else {
                sendResp("HTTP/1.1 400\r\nConnection: close\r\n\r\n激活码错误");
            }
        }
    }
    else if (startsWith(path, "/api/weather?")) {
        string city = "beijing";
        auto cp = path.find("city=");
        if (cp != string::npos) city = urlDecode(path.substr(cp + 5));
        string out = fetchWeather(city);
        sendResp("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n" + out);
    }
    else if (path == "/api/proxy/start") {
        if (!isProxyRunning) {
            isProxyRunning = true;
            thread(runProxyServer).detach();
            sendResp("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n代理已启动，端口8888");
        }
        else {
            sendResp("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n代理已在运行");
        }
    }
    else if (startsWith(path, "/api/send?")) {
        size_t fP = path.find("file=");
        size_t iP = path.find("&ip=");
        if (fP == string::npos || iP == string::npos) {
            sendResp("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n参数错误");
            CLOSE_SOCKET(client);
            return;
        }
        string fileName = urlDecode(path.substr(fP + 5, iP - (fP + 5)));
        string targetIp = urlDecode(path.substr(iP + 4));
        if (!safeFilename(fileName) || !fs::exists(fileName)) {
            sendResp("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n文件不存在");
            CLOSE_SOCKET(client);
            return;
        }
        SocketType sendSock = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in targetAddr{};
        targetAddr.sin_family = AF_INET;
        targetAddr.sin_port = htons(HTTP_PORT);
        targetAddr.sin_addr.s_addr = inet_addr(targetIp.c_str());
        if (connect(sendSock, (sockaddr*)&targetAddr, sizeof(targetAddr)) == SOCK_ERROR) {
            CLOSE_SOCKET(sendSock);
            sendResp("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n连接对方失败");
            CLOSE_SOCKET(client);
            return;
        }
        string boundary = "----GeekBoundary";
        ifstream in(fileName, ios::binary);
        string fileContent((istreambuf_iterator<char>(in)), istreambuf_iterator<char>());
        string postData = "--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + fileName + "\"\r\nContent-Type: application/octet-stream\r\n\r\n" + fileContent + "\r\n--" + boundary + "--\r\n";
        string httpHeader = "POST /upload HTTP/1.1\r\nHost: " + targetIp + "\r\nContent-Type: multipart/form-data; boundary=" + boundary + "\r\nContent-Length: " + to_string(postData.size()) + "\r\nConnection: close\r\n\r\n";
        string packet = httpHeader + postData;
        sendAll(sendSock, packet.c_str(), packet.size());
        CLOSE_SOCKET(sendSock);
        sendResp("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n文件发送成功");
    }
    else if (path == "/upload") {
        auto hEnd = req.find("\r\n\r\n");
        if (hEnd == string::npos) {
            sendResp("HTTP/1.1 400\r\nConnection: close\r\n\r\nBad request");
            CLOSE_SOCKET(client);
            return;
        }
        string head = req.substr(0, hEnd);
        string body = req.substr(hEnd + 4);
        auto bPos = head.find("boundary=");
        if (bPos == string::npos) {
            sendResp("HTTP/1.1 400\r\nConnection: close\r\n\r\nNo boundary");
            CLOSE_SOCKET(client);
            return;
        }
        auto bEnd = head.find("\r\n", bPos);
        if (bEnd == string::npos) bEnd = head.size();
        string boundary = "--" + head.substr(bPos + 9, bEnd - (bPos + 9));
        auto fileStart = body.find("filename=\"");
        if (fileStart == string::npos) {
            sendResp("HTTP/1.1 400\r\nConnection: close\r\n\r\nNo file");
            CLOSE_SOCKET(client);
            return;
        }
        auto fnS = fileStart + 10;
        auto fnE = body.find("\"", fnS);
        string fn = urlDecode(body.substr(fnS, fnE - fnS));
        if (!safeFilename(fn) || !check_path_safe(fn)) {
            sendResp("HTTP/1.1 403\r\nConnection: close\r\n\r\nInvalid filename");
            CLOSE_SOCKET(client);
            return;
        }
        auto dataStart = body.find("\r\n\r\n", fnE);
        if (dataStart == string::npos) {
            sendResp("HTTP/1.1 400\r\nConnection: close\r\n\r\nNo data");
            CLOSE_SOCKET(client);
            return;
        }
        dataStart += 4;
        auto dataEnd = body.find("\r\n" + boundary, dataStart);
        if (dataEnd == string::npos) {
            sendResp("HTTP/1.1 400\r\nConnection: close\r\n\r\nTruncated");
            CLOSE_SOCKET(client);
            return;
        }
        string fileData = body.substr(dataStart, dataEnd - dataStart);
        int64_t sz = (int64_t)fileData.size();
        size_t limit = effectiveVip ? VIP_UPLOAD_LIMIT : NORMAL_UPLOAD_LIMIT;
        if ((size_t)sz > limit) {
            sendResp("HTTP/1.1 413\r\nConnection: close\r\n\r\n超出配额");
            CLOSE_SOCKET(client);
            return;
        }
        if (loginUid != -1 && !auth.can_upload(loginUid, sz)) {
            sendResp("HTTP/1.1 413\r\nConnection: close\r\n\r\n超出配额");
            CLOSE_SOCKET(client);
            return;
        }
        ofstream f(fn, ios::binary);
        f.write(fileData.data(), fileData.size());
        f.close();
        if (loginUid != -1) auth.add_used(loginUid, sz);
        sendResp("HTTP/1.1 302 Found\r\nLocation: /\r\nConnection: close\r\n\r\n");
    }
    else {
        sendResp("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n404");
    }

    CLOSE_SOCKET(client);
}
string read_password() {
    string s;

#ifdef _WIN32
    int c;
    while ((c = _getch()) != '\r' && c != '\n') {
        if (c == 8) {
            if (!s.empty()) {
                s.pop_back();
                cout << "\b \b";
            }
        }
        else {
            s.push_back((char)c);
            cout << '*';
        }
    }
    cout << "\n";
#else
    getline(cin, s);
#endif

    return s;
}

int main() {
#ifdef _WIN32
    SetConsoleOutputCP(65001);
    SetConsoleCP(65001);
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif


    if (!auth.has_user(1)) {
        string pwd1, pwd2;

        cout << "首次运行，请设置管理员密码：\n";

        while (true) {
            cout << "输入新密码：";
            pwd1 = read_password();

            cout << "再输入一次：";
            pwd2 = read_password();

            if (!pwd1.empty() && pwd1 == pwd2) break;

            cout << "两次不一致或为空，重来。\n";
        }

        auth.create_user(1, "admin", pwd1, ROLE_ADMIN, 1024LL * 1024 * 1024);
        cout << "管理员已创建。\n";
    }

    SocketType listenFd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenFd == INVALID_SOCK) {
        cerr << "create listen socket failed\n";
        return 1;
    }

    int opt = 1;
    setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)HTTP_PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (::bind(listenFd, (sockaddr*)&addr, sizeof(addr)) != 0) {
        cerr << "bind failed\n";
        CLOSE_SOCKET(listenFd);
        return 1;
    }

    if (listen(listenFd, 128) == SOCK_ERROR) {
        cerr << "listen failed\n";
        CLOSE_SOCKET(listenFd);
        return 1;
    }

    cout << "Server running on http://127.0.0.1:" << HTTP_PORT << "\n";
    cout << "listening...\n";

    while (true) {
        SocketType client = accept(listenFd, nullptr, nullptr);
        if (client == INVALID_SOCK) continue;
        pool.submit([client]() { handleClient(client); });
    }

    CLOSE_SOCKET(listenFd);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}