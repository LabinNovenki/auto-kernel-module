#pragma once
#include <chrono>
#include <functional>
#include <string>
#include <sys/ioctl.h>
#include <unistd.h>
#include "akdbg_uapi.h"

// The kernel owns the lease, so SIGKILL, a dead socket, or a stuck worker cannot
// leave a group in SIGSTOP. The current hardware-stop token remains separate.
class SnapshotGroupGuard {
public:
    SnapshotGroupGuard(int device_fd, int pid, unsigned timeout_ms)
        : device_fd_(device_fd), pid_(pid), timeout_ms_(timeout_ms) {}
    SnapshotGroupGuard(const SnapshotGroupGuard&) = delete;
    SnapshotGroupGuard& operator=(const SnapshotGroupGuard&) = delete;
    ~SnapshotGroupGuard() { release(); }

    bool pause(const std::function<bool()>& identity_matches,
               const std::function<bool()>& other_threads_stopped) {
        if (!identity_matches()) { reason_ = "process_identity_changed"; return false; }
        auto request = make_request(AKDBG_GROUP_PAUSE);
        if (ioctl(device_fd_, AKDBG_IOC_GROUP_SNAPSHOT, &request) != 0) {
            reason_ = "group_pause_failed:" + std::to_string(errno); return false;
        }
        owned_ = true;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms_);
        do {
            if (!identity_matches()) { reason_ = "process_identity_changed"; return false; }
            if (other_threads_stopped()) return valid();
            usleep(1000);
        } while (std::chrono::steady_clock::now() < deadline);
        reason_ = "group_pause_timeout"; return false;
    }

    bool valid() {
        if (!owned_) return false;
        auto request = make_request(AKDBG_GROUP_QUERY);
        if (ioctl(device_fd_, AKDBG_IOC_GROUP_SNAPSHOT, &request) != 0 || !(request.flags & AKDBG_GROUP_ACTIVE)) {
            reason_ = "group_lease_expired"; return false;
        }
        return true;
    }

    bool release() {
        if (!owned_) return true;
        auto request = make_request(AKDBG_GROUP_RESUME);
        if (ioctl(device_fd_, AKDBG_IOC_GROUP_SNAPSHOT, &request) != 0) {
            reason_ = "group_resume_failed:" + std::to_string(errno); return false;
        }
        owned_ = false; return true;
    }
    const std::string& reason() const { return reason_; }

private:
    akdbg_group_snapshot make_request(unsigned action) const {
        akdbg_group_snapshot request{};
        request.hdr.magic = AKDBG_PROTOCOL_MAGIC;
        request.hdr.abi_version = 10;
        request.hdr.command = AKDBG_CMD_GROUP_SNAPSHOT;
        request.pid = pid_; request.action = action; request.timeout_ms = timeout_ms_;
        return request;
    }
    int device_fd_, pid_;
    unsigned timeout_ms_;
    bool owned_ = false;
    std::string reason_;
};
