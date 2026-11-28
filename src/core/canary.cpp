#include "core/canary.hpp"

#include <fcntl.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <filesystem>
#include <vector>

namespace sentinel {
namespace {

struct Pending {
    CanaryMonitor::Callback callback;
    AlertEvent event;
};

void deliver(void* context) {
    auto* pending = static_cast<Pending*>(context);
    if (pending->callback) pending->callback(pending->event);
    delete pending;
}

int64_t now_unix() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// Only temp-dir canaries are disposable; the one in ~/.ssh must survive.
bool is_temp_path(const std::string& path) {
    auto within = [&path](const std::string& root) {
        return !root.empty() && path.size() > root.size() &&
               path.compare(0, root.size(), root) == 0 && path[root.size()] == '/';
    };
    std::error_code ec;
    const std::string tmp = std::filesystem::temp_directory_path(ec).string();
    if (!ec && within(tmp)) return true;
    return within("/private/tmp") || within("/tmp") || within("/var/folders") ||
           within("/private/var/folders");
}

}  // namespace

CanaryMonitor::CanaryMonitor(CodeSignInspector& inspector, Callback callback)
    : inspector_(inspector), callback_(std::move(callback)) {}

CanaryMonitor::~CanaryMonitor() {
    stop();
}

bool CanaryMonitor::start(const std::string& fifo_path, dispatch_queue_t emit_queue) {
    if (active()) return true;
    if (fifo_path.empty() || !emit_queue) return false;
    stopping_ = false;
    created_ = false;

    std::error_code ec;
    const std::filesystem::path parent = std::filesystem::path(fifo_path).parent_path();
    if (parent.empty() || !std::filesystem::is_directory(parent, ec)) return false;

    struct stat existing {};
    if (::lstat(fifo_path.c_str(), &existing) != 0) {
        if (errno != ENOENT) return false;
        if (::mkfifo(fifo_path.c_str(), 0600) != 0) {
            // another instance may have won the race
            if (errno != EEXIST) return false;
        } else {
            created_ = true;
        }
    }

    struct stat fifo {};
    if (::lstat(fifo_path.c_str(), &fifo) != 0 || !S_ISFIFO(fifo.st_mode)) {
        return false;  // never clobber a real key or file
    }
    dev_ = fifo.st_dev;
    ino_ = fifo.st_ino;
    path_ = fifo_path;
    emit_queue_ = emit_queue;
    dispatch_retain(emit_queue_);
    thread_ = std::thread([this] { run(); });
    return true;
}

void CanaryMonitor::stop() {
    if (!active()) return;
    stopping_ = true;
    // a read-side open is what unblocks the writer blocked in run()
    const int wake = ::open(path_.c_str(), O_RDONLY | O_NONBLOCK);
    thread_.join();
    if (wake >= 0) ::close(wake);
    stopping_ = false;
    if (emit_queue_) {
        dispatch_release(emit_queue_);
        emit_queue_ = nullptr;
    }
    if (created_ && is_temp_path(path_)) ::unlink(path_.c_str());
    created_ = false;
}

pid_t CanaryMonitor::find_reader() {
    const int needed = proc_listallpids(nullptr, 0);
    if (needed <= 0) return 0;
    // proc_listallpids() has returned bytes in some SDKs and a count in others;
    // over-allocate for both so a scan never truncates the process list.
    std::vector<pid_t> pids(static_cast<size_t>(needed) * 2 + 64);
    const int count = proc_listallpids(pids.data(), static_cast<int>(pids.size() * sizeof(pid_t)));
    if (count <= 0) return 0;
    pids.resize(static_cast<size_t>(count));

    const pid_t self = getpid();
    for (pid_t pid : pids) {
        if (pid <= 0 || pid == self) continue;
        const int fd_bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nullptr, 0);
        if (fd_bytes <= 0) continue;
        std::vector<proc_fdinfo> fds(static_cast<size_t>(fd_bytes) / sizeof(proc_fdinfo) + 16);
        const int got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.data(),
                                     static_cast<int>(fds.size() * sizeof(proc_fdinfo)));
        if (got <= 0) continue;
        fds.resize(static_cast<size_t>(got) / sizeof(proc_fdinfo));

        for (const proc_fdinfo& fd : fds) {
            if (fd.proc_fdtype != PROX_FDTYPE_VNODE) continue;
            struct vnode_fdinfowithpath vnode {};
            if (proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDVNODEPATHINFO, &vnode,
                               sizeof(vnode)) != sizeof(vnode)) {
                continue;
            }
            const struct vinfo_stat& st = vnode.pvip.vip_vi.vi_stat;
            if (static_cast<dev_t>(st.vst_dev) == dev_ && static_cast<ino_t>(st.vst_ino) == ino_) {
                return pid;
            }
        }
    }
    return 0;
}

void CanaryMonitor::run() {
    while (!stopping_) {
        const int wfd = ::open(path_.c_str(), O_WRONLY);  // blocks until a reader
        if (wfd < 0) {
            if (stopping_) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }
        if (stopping_) {
            ::close(wfd);
            break;
        }

        pid_t reader = 0;
        for (int attempt = 0; attempt < 10 && reader == 0; ++attempt) {
            reader = find_reader();
            if (reader == 0) std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }

        pid_t ppid = 0;
        std::string exe_path;
        if (reader > 0) {
            struct proc_bsdinfo bsd {};
            if (proc_pidinfo(reader, PROC_PIDTBSDINFO, 0, &bsd, sizeof(bsd)) == sizeof(bsd)) {
                ppid = static_cast<pid_t>(bsd.pbi_ppid);
            }
            char exe[PROC_PIDPATHINFO_MAXSIZE] = {0};
            if (proc_pidpath(reader, exe, sizeof(exe)) > 0) exe_path = exe;
        }
        const BinaryIdentity identity = inspector_.inspect(exe_path);
        ::close(wfd);  // release the reader asap

        if (reader > 0) {
            const std::string name = std::filesystem::path(path_).filename().string();
            const std::string binary = exe_path.empty() ? "unknown" : exe_path;
            AlertEvent event;
            event.timestamp_unix = now_unix();
            event.kind = AlertKind::CanaryTriggered;
            event.pid = reader;
            event.ppid = ppid;
            event.title = name.empty() ? "SSH canary read" : "SSH canary read: " + name;
            event.summary = binary + " (pid " + std::to_string(reader) +
                            ") opened a file in ~/.ssh";
            event.details = "path: " + path_ + "\npid: " + std::to_string(reader) +
                            "\nppid: " + std::to_string(ppid) + "\nbinary: " + exe_path +
                            "\nidentity: " + identity.canonical_key() +
                            "\nsha256: " + identity.sha256 +
                            "\nsigned: " +
                            (identity.is_validly_signed ? "yes" : "no / ad-hoc");
            auto* pending = new Pending{callback_, std::move(event)};
            dispatch_async_f(emit_queue_, pending, &deliver);
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
}

}  // namespace sentinel
