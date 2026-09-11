#include "json.hpp"
#include <iostream>
#include <stdexcept>
using nlohmann::json;
static void check(bool ok) { if (!ok) throw std::runtime_error("JSON check failed"); }
int main() {
    auto j = json::parse(R"({"name":"\u03bb","items":[1,2,3],"large":18446744073709551615,"flag":true})");
    check(j["large"].get<uint64_t>() == UINT64_MAX);
    check(json::parse(j.dump()) == j);
    check(json::from_cbor(json::to_cbor(j)) == j);
    check(json::from_msgpack(json::to_msgpack(j)) == j);
    auto changed = j;
    changed["items"].push_back(42); changed["flag"] = false;
    check(j.patch(json::diff(j, changed)) == changed);
    check(changed.at(json::json_pointer("/items/3")) == 42);
    changed.merge_patch({{"flag", nullptr}, {"new", 42}});
    check(!changed.contains("flag") && changed["new"] == 42);
    bool caught = false;
    try { (void)json::parse("{invalid"); } catch (const json::parse_error &) { caught = true; }
    check(caught); caught = false;
    try { (void)j.at("missing"); } catch (const json::out_of_range &) { caught = true; }
    check(caught);
    json rows = json::array();
    for (int i = 0; i < 4096; ++i) rows.push_back({{"id", i}, {"text", std::to_string(i)}});
    auto copy = json::parse(rows.dump());
    long sum = 0; for (const auto &row : copy) sum += row.at("id").get<int>();
    check(sum == 8386560);
    std::cout << "json=ok\n";
}
