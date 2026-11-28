#include "test_framework.hpp"

namespace tf {

std::vector<TestCase>& registry() {
    static std::vector<TestCase> cases;
    return cases;
}

}  // namespace tf

int main() {
    int failures = 0;
    for (const tf::TestCase& test : tf::registry()) {
        try {
            test.fn();
            std::fprintf(stdout, "PASS %s\n", test.name.c_str());
        } catch (const std::exception& error) {
            ++failures;
            std::fprintf(stderr, "FAIL %s: %s\n", test.name.c_str(), error.what());
        }
    }
    std::fprintf(stdout, "%zu tests, %d failure(s)\n", tf::registry().size(), failures);
    return failures == 0 ? 0 : 1;
}
