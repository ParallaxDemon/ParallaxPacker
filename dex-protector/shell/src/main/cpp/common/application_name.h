#pragma once
#include <cstring>
#include <memory>
#include <new>

namespace app_lifecycle {
inline std::unique_ptr<char[]> class_name(const char *source) noexcept {
    if (!source) return nullptr;
    const auto length = strnlen(source, 65536);
    if (!length || length == 65536) return nullptr;
    std::unique_ptr<char[]> result(new (std::nothrow) char[length + 1]);
    if (!result) return nullptr;
    for (std::size_t i = 0; i < length; ++i) {
        result[i] = source[i] == '.' ? '/' : source[i];
    }
    result[length] = '\0';
    return result;
}
}
