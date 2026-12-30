#include "odskit/integrity.hpp"

#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>

#if defined(__unix__) || defined(__APPLE__)
#include <ifaddrs.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if defined(__linux__)
#include <sys/syscall.h>
#endif

namespace odskit {

namespace detail {

uint64_t inspect_proc_status_text(std::string_view status_text) noexcept {
    uint64_t flags = 0;
    std::size_t pos = status_text.find("TracerPid:");
    if (pos != std::string_view::npos) {
        pos += 10;
        while (pos < status_text.size() && (status_text[pos] == ' ' || status_text[pos] == '\t')) {
            ++pos;
        }
        if (pos < status_text.size() && status_text[pos] >= '1' && status_text[pos] <= '9') {
            flags |= IntegrityFlag::DebuggerAttached;
        }
    }
    return flags;
}

uint64_t inspect_proc_maps_text(std::string_view maps_text) noexcept {
    uint64_t flags = 0;
    if (maps_text.find("frida-agent") != std::string_view::npos ||
        maps_text.find("frida-gadget") != std::string_view::npos ||
        maps_text.find("gum-js-loop") != std::string_view::npos ||
        maps_text.find("XposedBridge") != std::string_view::npos ||
        maps_text.find("lspd") != std::string_view::npos ||
        maps_text.find("libsubstrate") != std::string_view::npos ||
        maps_text.find("ellekit") != std::string_view::npos) {
        flags |= IntegrityFlag::FridaOrInstrumentation;
    }

    if (maps_text.find("libhoudini.so") != std::string_view::npos ||
        maps_text.find("libndk_translation.so") != std::string_view::npos ||
        maps_text.find("rosetta") != std::string_view::npos) {
        flags |= IntegrityFlag::BinaryTranslationDetected;
        flags |= IntegrityFlag::EmulatorOrSimulator;
    }

    if (maps_text.find("com.lbe.parallel") != std::string_view::npos ||
        maps_text.find("io.va.exposed") != std::string_view::npos ||
        maps_text.find("com.excelliance.dualaid") != std::string_view::npos) {
        flags |= IntegrityFlag::AppClonerOrVirtualContainer;
    }

    // Anonymous rwxp executable-writable trampoline pages are a classic inline hook indicator
    std::size_t line_start = 0;
    while (line_start < maps_text.size()) {
        std::size_t line_end = maps_text.find('\n', line_start);
        if (line_end == std::string_view::npos) line_end = maps_text.size();
        std::string_view line = maps_text.substr(line_start, line_end - line_start);
        if (line.find(" rwxp ") != std::string_view::npos && line.find('/') == std::string_view::npos) {
            flags |= IntegrityFlag::InlineHookOrSyscallDiff;
        }
        line_start = line_end + 1;
    }
    return flags;
}

uint64_t inspect_mountinfo_text(std::string_view mount_text) noexcept {
    uint64_t flags = 0;
    if (mount_text.find("magisk") != std::string_view::npos ||
        mount_text.find("kernelsu") != std::string_view::npos ||
        mount_text.find("apatch") != std::string_view::npos ||
        mount_text.find("/var/jb") != std::string_view::npos) {
        flags |= IntegrityFlag::RootOrJailbreak;
    }
    if (mount_text.find("vboxsf") != std::string_view::npos ||
        mount_text.find("goldfish") != std::string_view::npos ||
        mount_text.find("qemu") != std::string_view::npos) {
        flags |= IntegrityFlag::EmulatorOrSimulator;
    }
    return flags;
}

bool is_vpn_iface_name(std::string_view name) noexcept {
    return name.starts_with("tun") ||
           name.starts_with("tap") ||
           name.starts_with("ppp") ||
           name.starts_with("wg") ||
           name.starts_with("ipsec") ||
           name.starts_with("utun");
}

} // namespace detail

IntegrityReport probe_runtime_integrity(uint64_t platform_extra_flags) {
    IntegrityReport report{};
    report.flags = platform_extra_flags;
    report.libc_syscall_consistent = true;

#if defined(__linux__)
    // 1. Direct syscall vs libc getpid consistency check (detects LD_PRELOAD / PLT / inline getpid hooks)
    const pid_t libc_pid = ::getpid();
    const long sys_pid = ::syscall(SYS_getpid);
    if (sys_pid > 0 && static_cast<pid_t>(sys_pid) != libc_pid) {
        report.libc_syscall_consistent = false;
        report.flags |= IntegrityFlag::InlineHookOrSyscallDiff;
    }

    auto read_proc_file = [](const char* path) -> std::string {
        std::ifstream ifs(path);
        if (!ifs.is_open()) return {};
        std::ostringstream ss;
        ss << ifs.rdbuf();
        return ss.str();
    };

    report.flags |= detail::inspect_proc_status_text(read_proc_file("/proc/self/status"));
    report.flags |= detail::inspect_proc_maps_text(read_proc_file("/proc/self/maps"));
    report.flags |= detail::inspect_mountinfo_text(read_proc_file("/proc/self/mountinfo"));
#endif

#if defined(__unix__) || defined(__APPLE__)
    static constexpr const char* kRootPaths[] = {
        "/system/app/Superuser.apk",
        "/sbin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/data/adb/magisk",
        "/data/adb/ksu",
        "/var/jb/usr/bin/su",
        "/Applications/Cydia.app"
    };
    struct stat st{};
    for (const char* p : kRootPaths) {
        if (::stat(p, &st) == 0) {
            report.flags |= IntegrityFlag::RootOrJailbreak;
            break;
        }
    }

    struct ifaddrs* ifaddr = nullptr;
    if (::getifaddrs(&ifaddr) == 0 && ifaddr != nullptr) {
        for (auto* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
            if (ifa->ifa_name != nullptr && detail::is_vpn_iface_name(ifa->ifa_name)) {
                report.flags |= IntegrityFlag::VpnActive;
                break;
            }
        }
        ::freeifaddrs(ifaddr);
    }

    if (std::getenv("HTTP_PROXY") != nullptr || std::getenv("HTTPS_PROXY") != nullptr) {
        report.flags |= IntegrityFlag::ProxyOrUserCaDetected;
    }
#endif

    return report;
}

} // namespace odskit
