// A small C++17 reader of floor plans in JSON, as a fuzz target (#286, #287):
//
//   {"rooms": [{"name": "hall", "poly": [[0,0],[4,0],[4,3]], "doors": [1]}]}
//
// It has the shape of a real importer (a recursive JSON reader into a variant
// tree, then a conversion that allocates) and one planted bug: a door names
// the wall it is in, and the check lets through the index one past the last
// wall. The store then lands in the heap block after the room's walls, and the
// damage is noticed later, when the plan is put together: the kind of crash
// whose cause watch_last_write finds.

#include <cstdint>
#include <cstdlib>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace {

struct Value;
using Array = std::vector<Value>;
using Object = std::map<std::string, Value>;
struct Value {
    std::variant<std::nullptr_t, bool, double, std::string, std::shared_ptr<Array>, std::shared_ptr<Object>> v;
};

struct Bad : std::runtime_error {
    using std::runtime_error::runtime_error;
};

class Reader {
public:
    explicit Reader(std::string_view s) : s_(s) {}
    Value all() {
        Value v = value(0);
        ws();
        if (i_ != s_.size()) throw Bad("trailing bytes");
        return v;
    }

private:
    std::string_view s_;
    std::size_t i_ = 0;

    void ws() { while (i_ < s_.size() && (s_[i_] == ' ' || s_[i_] == '\n' || s_[i_] == '\t' || s_[i_] == '\r')) i_++; }
    char peek() { ws(); return i_ < s_.size() ? s_[i_] : '\0'; }
    void want(char c) { if (peek() != c) throw Bad("syntax"); i_++; }
    bool word(std::string_view w) { if (s_.substr(i_, w.size()) != w) return false; i_ += w.size(); return true; }

    std::string string() {
        want('"');
        std::string out;
        for (;;) {
            if (i_ >= s_.size()) throw Bad("open string");
            char c = s_[i_++];
            if (c == '"') return out;
            if (c == '\\') { if (i_ >= s_.size()) throw Bad("open escape"); c = s_[i_++]; }
            out += c;
        }
    }
    Value value(int depth) {
        if (depth > 32) throw Bad("too deep");
        switch (peek()) {
        case '{': {
            auto o = std::make_shared<Object>();
            i_++;
            if (peek() == '}') { i_++; return {o}; }
            for (;;) {
                std::string k = string();
                want(':');
                (*o)[k] = value(depth + 1);
                if (peek() == ',') { i_++; continue; }
                want('}');
                return {o};
            }
        }
        case '[': {
            auto a = std::make_shared<Array>();
            i_++;
            if (peek() == ']') { i_++; return {a}; }
            for (;;) {
                a->push_back(value(depth + 1));
                if (peek() == ',') { i_++; continue; }
                want(']');
                return {a};
            }
        }
        case '"': return {string()};
        case 't': if (word("true")) return {true}; break;
        case 'f': if (word("false")) return {false}; break;
        case 'n': if (word("null")) return {nullptr}; break;
        default: {
            std::size_t b = i_;
            while (i_ < s_.size() && (std::string_view("+-.eE").find(s_[i_]) != std::string_view::npos ||
                                      (s_[i_] >= '0' && s_[i_] <= '9'))) i_++;
            if (b == i_) break;
            std::string t(s_.substr(b, i_ - b));
            char* end = nullptr;
            double d = std::strtod(t.c_str(), &end);
            if (end != t.c_str() + t.size()) break;
            return {d};
        }
        }
        throw Bad("syntax");
    }
};

struct Wall { double x0, y0, x1, y1; long door; };
struct Room {
    std::string name;
    std::size_t nwalls = 0;
    Wall*       walls = nullptr;       // nwalls of them
    struct Tag { Room* owner; std::size_t walls; double pad[3]; };
    Room() = default;
    Room(const Room&) = delete;
    ~Room() { std::free(walls); }
};

const Array& array(const Object& o, const char* k) {
    auto it = o.find(k);
    if (it == o.end() || !std::holds_alternative<std::shared_ptr<Array>>(it->second.v)) throw Bad(k);
    return *std::get<std::shared_ptr<Array>>(it->second.v);
}
double number(const Value& v) {
    if (!std::holds_alternative<double>(v.v)) throw Bad("number");
    return std::get<double>(v.v);
}

std::unique_ptr<Room> room(const Value& v) {
    if (!std::holds_alternative<std::shared_ptr<Object>>(v.v)) throw Bad("room");
    const Object& o = *std::get<std::shared_ptr<Object>>(v.v);
    auto r = std::make_unique<Room>();
    if (auto n = o.find("name"); n != o.end() && std::holds_alternative<std::string>(n->second.v)) r->name = std::get<std::string>(n->second.v);
    const Array& poly = array(o, "poly");
    if (poly.size() < 3 || poly.size() > 64) throw Bad("poly");
    r->nwalls = poly.size();
    // The walls and the room's tag after them, as one importer's arena would.
    char* block = static_cast<char*>(std::malloc(r->nwalls * sizeof(Wall) + sizeof(Room::Tag)));
    r->walls = reinterpret_cast<Wall*>(block);
    auto* tag = reinterpret_cast<Room::Tag*>(block + r->nwalls * sizeof(Wall));
    *tag = {r.get(), r->nwalls, {0, 0, 0}};
    for (std::size_t i = 0; i < poly.size(); i++) {
        auto pt = [&](std::size_t k) -> const Array& {
            const Value& p = poly[k % poly.size()];
            if (!std::holds_alternative<std::shared_ptr<Array>>(p.v)) throw Bad("point");
            const Array& a = *std::get<std::shared_ptr<Array>>(p.v);
            if (a.size() != 2) throw Bad("point");
            return a;
        };
        r->walls[i] = {number(pt(i)[0]), number(pt(i)[1]), number(pt(i + 1)[0]), number(pt(i + 1)[1]), -1};
    }
    if (o.count("doors")) {
        long n = 0;
        for (const Value& d : array(o, "doors")) {
            double w = number(d);
            if (w < 0 || w > static_cast<double>(r->nwalls)) throw Bad("door");       // the bug: >= is meant
            Wall& wall = r->walls[static_cast<std::size_t>(w)];
            wall.x0 += 0.5;                                                            // the door's frame
            wall.door = n++;
        }
    }
    return r;
}

double plan(const Value& v) {
    if (!std::holds_alternative<std::shared_ptr<Object>>(v.v)) throw Bad("plan");
    std::vector<std::unique_ptr<Room>> rooms;
    for (const Value& r : array(*std::get<std::shared_ptr<Object>>(v.v), "rooms")) rooms.push_back(room(r));
    double length = 0;
    for (auto& r : rooms) {
        auto* tag = reinterpret_cast<Room::Tag*>(r->walls + r->nwalls);
        const Room* owner = tag->owner;                                                // damaged by the store above
        for (std::size_t i = 0; i < owner->nwalls; i++) length += std::abs(r->walls[i].x1 - r->walls[i].x0);
    }
    return length;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    try {
        plan(Reader({reinterpret_cast<const char*>(data), size}).all());
    } catch (const Bad&) {
    }
    return 0;
}
