#pragma once

#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

namespace tf {

struct TestCase {
    std::string name;
    std::function<void()> fn;
};

std::vector<TestCase>& registry();

struct Registrar {
    Registrar(const std::string& name, std::function<void()> fn) {
        registry().push_back({name, std::move(fn)});
    }
};

inline std::string make_temp_dir(const std::string& prefix) {
    std::string pattern = "/private/tmp/" + prefix + "-XXXXXX";
    std::vector<char> buffer(pattern.begin(), pattern.end());
    buffer.push_back('\0');
    if (!mkdtemp(buffer.data())) throw std::runtime_error("mkdtemp failed");
    return std::string(buffer.data());
}

inline void write_file(const std::string& path, const std::string& content) {
    FILE* file = std::fopen(path.c_str(), "wb");
    if (!file) throw std::runtime_error("cannot open " + path);
    if (!content.empty()) std::fwrite(content.data(), 1, content.size(), file);
    std::fclose(file);
}

inline std::string read_file(const std::string& path) {
    FILE* file = std::fopen(path.c_str(), "rb");
    if (!file) return {};
    std::string out;
    char buffer[8192];
    size_t read = 0;
    while ((read = std::fread(buffer, 1, sizeof(buffer), file)) > 0) out.append(buffer, read);
    std::fclose(file);
    return out;
}

}  // namespace tf

#define TEST_CASE(name)                                  \
    static void name();                                  \
    static ::tf::Registrar registrar_##name(#name, name); \
    static void name()

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            throw std::runtime_error(std::string("CHECK failed: ") + #cond + " at " +    \
                                     __FILE__ + ":" + std::to_string(__LINE__));         \
        }                                                                                \
    } while (0)

#define CHECK_EQ(a, b)                                                                   \
    do {                                                                                 \
        const auto& _lhs = (a);                                                          \
        const auto& _rhs = (b);                                                          \
        if (!(_lhs == _rhs)) {                                                           \
            throw std::runtime_error(std::string("CHECK_EQ failed: ") + #a " == " #b +   \
                                     " at " + __FILE__ + ":" +                           \
                                     std::to_string(__LINE__));                          \
        }                                                                                \
    } while (0)
