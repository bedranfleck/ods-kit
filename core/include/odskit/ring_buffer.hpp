#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <vector>

namespace odskit {

/// Wait-free Single-Producer Single-Consumer ring buffer for sub-microsecond UI event ingestion.
/// If full, overwrites oldest or drops newest safely without blocking the UI thread.
template <typename T, std::size_t CapacityPow2>
class SpscRingBuffer {
    static_assert((CapacityPow2 & (CapacityPow2 - 1)) == 0, "CapacityPow2 must be a power of 2");

public:
    SpscRingBuffer() = default;

    bool try_push(const T& item) noexcept {
        const std::size_t head = head_.load(std::memory_order_relaxed);
        const std::size_t next = (head + 1) & kMask;
        if (next == tail_.load(std::memory_order_acquire)) {
            return false; // Buffer full
        }
        buffer_[head] = item;
        head_.store(next, std::memory_order_release);
        return true;
    }

    bool try_pop(T& out) noexcept {
        const std::size_t tail = tail_.load(std::memory_order_relaxed);
        if (tail == head_.load(std::memory_order_acquire)) {
            return false; // Empty
        }
        out = buffer_[tail];
        tail_.store((tail + 1) & kMask, std::memory_order_release);
        return true;
    }

    void drain_to(std::vector<T>& dest, std::size_t max_keep = CapacityPow2) {
        T item{};
        while (try_pop(item)) {
            if (dest.size() >= max_keep) {
                dest.erase(dest.begin());
            }
            dest.push_back(item);
        }
    }

    std::size_t size_approx() const noexcept {
        const std::size_t head = head_.load(std::memory_order_acquire);
        const std::size_t tail = tail_.load(std::memory_order_acquire);
        return (head - tail) & kMask;
    }

private:
    static constexpr std::size_t kMask = CapacityPow2 - 1;
    alignas(64) std::atomic<std::size_t> head_{0};
    alignas(64) std::atomic<std::size_t> tail_{0};
    std::array<T, CapacityPow2> buffer_{};
};

} // namespace odskit
