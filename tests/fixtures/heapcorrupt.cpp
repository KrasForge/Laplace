// A seeded C++ heap corruption for debuggers and agents to diagnose (#285).
//
// An inventory of parts, each with a label in a heap buffer, processes a list
// of renames. One rename is longer than the buffer it goes into, and the copy
// runs over the object that lives behind it. Nothing notices for a long while:
// the program aborts in audit(), far from the cause.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

struct Part {
    static constexpr std::uint32_t kAlive = 0xA11CE5ED;
    char          label[24] = {};
    std::uint32_t alive = kAlive;
    std::uint32_t count = 0;
};

struct Rename {
    std::size_t part;
    std::string label;
};

class Inventory {
public:
    explicit Inventory(std::size_t n) {
        for (std::size_t i = 0; i < n; i++) parts_.push_back(std::make_unique<Part>());
    }
    void rename(const Rename& r) {
        copy_label(parts_[r.part]->label, r.label);
    }
    void restock(std::size_t part, std::uint32_t n) { parts_[part]->count += n; }
    void audit() const {
        for (std::size_t i = 0; i < parts_.size(); i++) {
            if (parts_[i]->alive != Part::kAlive) {
                std::printf("audit: part %zu at %p is damaged: alive=%08x at %p\n", i,
                            static_cast<const void*>(parts_[i].get()), parts_[i]->alive,
                            static_cast<const void*>(&parts_[i]->alive));
                std::fflush(stdout);
                std::abort();
            }
        }
    }

private:
    static void copy_label(char* to, const std::string& from) {
        for (std::size_t i = 0; i <= from.size(); i++) to[i] = from.c_str()[i];
    }
    std::vector<std::unique_ptr<Part>> parts_;
};

int main(int argc, char** argv) {
    const std::uint32_t seed = argc > 1 ? static_cast<std::uint32_t>(std::strtoul(argv[1], nullptr, 0)) : 1;
    std::uint32_t x = seed * 2654435761u + 1;
    auto next = [&x](std::uint32_t n) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; return x % n; };

    Inventory inv(64);
    std::vector<Rename> renames;
    const std::size_t bad = 200 + next(200);
    for (std::size_t i = 0; i < 600; i++) {
        renames.push_back({next(64), "part-" + std::to_string(next(100000))});
        if (i == bad) renames.back().label = "a-label-of-26-characters-ab";
    }
    for (const Rename& r : renames) {
        inv.rename(r);
        for (int k = 0; k < 50; k++) inv.restock(next(64), 1);
    }
    std::puts("renamed and restocked");
    inv.audit();
    std::puts("audit: every part is fine");
}
