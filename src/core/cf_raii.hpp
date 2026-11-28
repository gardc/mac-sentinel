#pragma once

#include <CoreFoundation/CoreFoundation.h>

namespace sentinel {

// Minimal RAII owner for any CFTypeRef (CFString, CFDictionary, SecStaticCode,
// SCDynamicStore, ...). Not for FSEventStreamRef (has its own release fn).
template <typename T>
class CFRef {
public:
    explicit CFRef(T ref = nullptr) noexcept : ref_(ref) {}
    ~CFRef() {
        if (ref_) CFRelease(ref_);
    }
    CFRef(const CFRef&) = delete;
    CFRef& operator=(const CFRef&) = delete;
    CFRef(CFRef&& other) noexcept : ref_(other.ref_) { other.ref_ = nullptr; }
    CFRef& operator=(CFRef&& other) noexcept {
        if (this != &other) {
            if (ref_) CFRelease(ref_);
            ref_ = other.ref_;
            other.ref_ = nullptr;
        }
        return *this;
    }

    T get() const noexcept { return ref_; }
    T* put() noexcept {
        if (ref_) {
            CFRelease(ref_);
            ref_ = nullptr;
        }
        return &ref_;
    }
    explicit operator bool() const noexcept { return ref_ != nullptr; }

private:
    T ref_;
};

}  // namespace sentinel
