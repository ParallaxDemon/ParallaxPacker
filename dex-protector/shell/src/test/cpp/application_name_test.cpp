#include "application_name.h"
#include <cassert>
#include <string>

int main() {
    using app_lifecycle::class_name;
    assert(!class_name(nullptr));
    assert(!class_name(""));
    for (size_t size : {1, 127, 128, 129, 8192, 65535}) {
        std::string input(size, 'a');
        input[0] = '.';
        auto output = class_name(input.c_str());
        input[0] = '/';
        assert(output && input == output.get());
    }
    assert(!class_name(std::string(65536, 'a').c_str()));
}
