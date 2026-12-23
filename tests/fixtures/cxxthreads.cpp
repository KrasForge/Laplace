// C++ threads, condition variables, futures, exceptions, streams, epoll, and
// signals under recording (#282).

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <fstream>
#include <future>
#include <iostream>
#include <map>
#include <mutex>
#include <queue>
#include <random>
#include <stdexcept>
#include <string>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>
#include <vector>

static std::atomic<int> g_signals{0};

int main() {
    std::mutex m;
    std::condition_variable cv;
    std::queue<int> q;
    bool done = false;
    std::atomic<long> sum{0};
    std::vector<std::thread> workers;
    for (int w = 0; w < 4; w++) {
        workers.emplace_back([&] {
            for (;;) {
                std::unique_lock<std::mutex> l(m);
                cv.wait(l, [&] { return done || !q.empty(); });
                if (q.empty()) return;
                int v = q.front();
                q.pop();
                l.unlock();
                sum += v;
            }
        });
    }
    for (int i = 1; i <= 2000; i++) {
        { std::lock_guard<std::mutex> l(m); q.push(i); }
        cv.notify_one();
    }
    { std::lock_guard<std::mutex> l(m); done = true; }
    cv.notify_all();
    for (auto& t : workers) t.join();

    auto failed = std::async(std::launch::async, []() -> int { throw std::runtime_error("from another thread"); });
    std::string caught;
    try { failed.get(); } catch (const std::exception& e) { caught = e.what(); }

    std::signal(SIGUSR1, [](int) { g_signals++; });
    int ep = epoll_create1(0), ev = eventfd(0, EFD_NONBLOCK);
    epoll_event want{};
    want.events = EPOLLIN;
    want.data.u32 = 7;
    epoll_ctl(ep, EPOLL_CTL_ADD, ev, &want);
    std::thread poke([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(3));
        std::raise(SIGUSR1);
        std::uint64_t one = 1;
        if (write(ev, &one, 8) != 8) std::abort();
    });
    epoll_event got{};
    int n;
    do n = epoll_wait(ep, &got, 1, 1000); while (n < 0);
    poke.join();

    std::random_device rd;
    std::mt19937_64 rng(rd());
    std::map<std::string, std::uint64_t> words;
    for (int i = 0; i < 5000; i++) words["k" + std::to_string(rng() % 700)] += rng();
    { std::ofstream f("/tmp/cxx.txt"); for (auto& [k, v] : words) f << k << ' ' << v << '\n'; }
    std::ifstream f("/tmp/cxx.txt");
    std::size_t lines = 0;
    for (std::string s; std::getline(f, s);) lines++;
    std::cout << "cxx: sum " << sum << ", caught '" << caught << "', epoll " << n << " data " << got.data.u32 << ", signals "
              << g_signals << ", " << (lines == words.size() ? "all" : "NOT ALL") << " lines back" << std::endl;
}
