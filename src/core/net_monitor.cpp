#include "core/net_monitor.hpp"

#include <arpa/inet.h>
#include <libproc.h>
#include <netinet/in.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <filesystem>

namespace sentinel {
namespace {

std::string ip_to_string(const in_sockinfo& info, bool local) {
    char buffer[INET6_ADDRSTRLEN] = {0};
    if (info.insi_vflag & INI_IPV4) {
        const auto& addr =
            local ? info.insi_laddr.ina_46.i46a_addr4 : info.insi_faddr.ina_46.i46a_addr4;
        if (!inet_ntop(AF_INET, &addr, buffer, sizeof(buffer))) return {};
    } else if (info.insi_vflag & INI_IPV6) {
        const auto& addr = local ? info.insi_laddr.ina_6 : info.insi_faddr.ina_6;
        if (!inet_ntop(AF_INET6, &addr, buffer, sizeof(buffer))) return {};
    }
    return buffer;
}

std::string display_name(const std::string& path) {
    if (path.empty()) return "unknown";
    return std::filesystem::path(path).filename().string();
}

bool is_unspecified(const std::string& ip) {
    return ip.empty() || ip == "0.0.0.0" || ip == "::";
}

int64_t now_unix() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

}  // namespace

NetMonitor::NetMonitor(Store& store, CodeSignInspector& inspector)
    : store_(store), inspector_(inspector) {}

const NetMonitor::ProcCacheEntry* NetMonitor::process_info(pid_t pid) {
    struct proc_bsdinfo bsd {};
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, sizeof(bsd)) != sizeof(bsd)) return nullptr;

    auto it = procs_.find(pid);
    if (it != procs_.end() && it->second.start_sec == bsd.pbi_start_tvsec) return &it->second;

    char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
    std::string exe_path;
    if (proc_pidpath(pid, path, sizeof(path)) > 0) exe_path = path;

    ProcCacheEntry entry;
    entry.start_sec = bsd.pbi_start_tvsec;
    entry.ppid = static_cast<pid_t>(bsd.pbi_ppid);
    entry.identity = inspector_.inspect(exe_path);
    auto inserted = procs_.insert_or_assign(pid, std::move(entry));
    return &inserted.first->second;
}

std::vector<SocketEndpoint> NetMonitor::endpoints_for_pid(pid_t pid) {
    std::vector<SocketEndpoint> out;
    int needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nullptr, 0);
    if (needed <= 0) return out;

    std::vector<proc_fdinfo> fds(static_cast<size_t>(needed) / sizeof(proc_fdinfo) + 16);
    int got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.data(),
                           static_cast<int>(fds.size() * sizeof(proc_fdinfo)));
    if (got <= 0) return out;
    fds.resize(static_cast<size_t>(got) / sizeof(proc_fdinfo));

    for (const proc_fdinfo& fd : fds) {
        if (fd.proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        socket_fdinfo socket_info {};
        if (proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &socket_info,
                           sizeof(socket_info)) != sizeof(socket_info)) {
            continue;
        }
        const int kind = socket_info.psi.soi_kind;
        if (kind != SOCKINFO_TCP && kind != SOCKINFO_IN) continue;

        const in_sockinfo& ini = kind == SOCKINFO_TCP
                                     ? socket_info.psi.soi_proto.pri_tcp.tcpsi_ini
                                     : socket_info.psi.soi_proto.pri_in;

        SocketEndpoint endpoint;
        endpoint.pid = pid;
        endpoint.tcp = kind == SOCKINFO_TCP;
        endpoint.local_ip = ip_to_string(ini, true);
        endpoint.remote_ip = ip_to_string(ini, false);
        endpoint.local_port = ntohs(static_cast<uint16_t>(ini.insi_lport));
        endpoint.remote_port = ntohs(static_cast<uint16_t>(ini.insi_fport));
        endpoint.listening =
            kind == SOCKINFO_TCP &&
            socket_info.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN;
        out.push_back(std::move(endpoint));
    }
    return out;
}

void NetMonitor::scan_once(bool seed_baseline_only,
                           const std::function<void(const AlertEvent&)>& emit) {
    const int bytes = proc_listallpids(nullptr, 0);
    if (bytes <= 0) return;
    std::vector<pid_t> pids(static_cast<size_t>(bytes) / sizeof(pid_t) + 64);
    const int count = proc_listallpids(pids.data(), static_cast<int>(pids.size() * sizeof(pid_t)));
    if (count <= 0) return;
    pids.resize(static_cast<size_t>(count));

    // Drop cache entries for dead pids so the map cannot grow without bound.
    for (auto it = procs_.begin(); it != procs_.end();) {
        struct proc_bsdinfo bsd {};
        if (proc_pidinfo(it->first, PROC_PIDTBSDINFO, 0, &bsd, sizeof(bsd)) != sizeof(bsd) ||
            bsd.pbi_start_tvsec != it->second.start_sec) {
            it = procs_.erase(it);
        } else {
            ++it;
        }
    }

    auto snapshot = std::make_shared<LiveSnapshot>();
    snapshot->captured_unix = now_unix();
    snapshot->processes.reserve(pids.size());

    for (pid_t pid : pids) {
        const ProcCacheEntry* proc = process_info(pid);
        if (!proc || proc->identity.exe_path.empty()) continue;
        RunningProcess process;
        process.pid = pid;
        process.ppid = proc->ppid;
        process.identity = proc->identity;
        snapshot->processes.push_back(std::move(process));
        scan_pid_internal(pid, seed_baseline_only, emit, snapshot.get());
    }

    std::map<pid_t, size_t> by_pid;
    for (size_t i = 0; i < snapshot->processes.size(); ++i) {
        by_pid[snapshot->processes[i].pid] = i;
    }
    for (const ActiveSocket& socket : snapshot->sockets) {
        auto it = by_pid.find(socket.endpoint.pid);
        if (it == by_pid.end()) continue;
        if (socket.endpoint.listening) {
            ++snapshot->processes[it->second].listening_ports;
        } else {
            ++snapshot->processes[it->second].open_connections;
        }
    }
    for (RunningProcess& process : snapshot->processes) {
        auto parent = by_pid.find(process.ppid);
        if (parent != by_pid.end()) {
            process.parent_name =
                display_name(snapshot->processes[parent->second].identity.exe_path);
        }
    }

    {
        std::lock_guard<std::mutex> lock(snapshot_mutex_);
        snapshot_ = std::move(snapshot);
    }
}

std::shared_ptr<const LiveSnapshot> NetMonitor::latest_snapshot() const {
    std::lock_guard<std::mutex> lock(snapshot_mutex_);
    return snapshot_;
}

void NetMonitor::scan_pid(pid_t pid, bool seed_baseline_only,
                          const std::function<void(const AlertEvent&)>& emit) {
    scan_pid_internal(pid, seed_baseline_only, emit, nullptr);
}

void NetMonitor::scan_pid_internal(pid_t pid, bool seed_baseline_only,
                                   const std::function<void(const AlertEvent&)>& emit,
                                   LiveSnapshot* snapshot) {
    if (pid <= 0) return;
    const ProcCacheEntry* proc = process_info(pid);
    if (!proc || proc->identity.exe_path.empty()) return;

    {
        for (const SocketEndpoint& endpoint : endpoints_for_pid(pid)) {
            if (snapshot) {
                ActiveSocket active;
                active.endpoint = endpoint;
                active.ppid = proc->ppid;
                active.identity = proc->identity;
                snapshot->sockets.push_back(std::move(active));
            }
            if (endpoint.listening) {
                if (endpoint.local_port == 0) continue;
                const std::string key =
                    proc->identity.canonical_key() + "|listen:" + std::to_string(endpoint.local_port);
                const bool first_time =
                    store_.mark_seen("net_listen", key, proc->identity.exe_path);
                if (!first_time || seed_baseline_only) continue;

                AlertEvent event;
                event.timestamp_unix = now_unix();
                event.kind = AlertKind::NetListen;
                event.pid = pid;
                event.ppid = proc->ppid;
                event.title = "New listener: " + display_name(proc->identity.exe_path) +
                              " :" + std::to_string(endpoint.local_port);
                event.summary = proc->identity.exe_path + " is listening on :" +
                                std::to_string(endpoint.local_port) +
                                (endpoint.local_ip.empty() ? "" : " (" + endpoint.local_ip + ")");
                event.details = "binary: " + proc->identity.exe_path +
                                "\npid: " + std::to_string(pid) +
                                "\nppid: " + std::to_string(proc->ppid) +
                                "\nport: " + std::to_string(endpoint.local_port) +
                                "\nbind: " + endpoint.local_ip +
                                "\nidentity: " + proc->identity.canonical_key() +
                                "\nsha256: " + proc->identity.sha256 +
                                "\nsigned: " +
                                (proc->identity.is_validly_signed ? "yes" : "no / ad-hoc");
                emit(event);
                continue;
            }

            if (endpoint.remote_port == 0 || is_unspecified(endpoint.remote_ip)) continue;
            const bool signed_bin = proc->identity.is_validly_signed &&
                                    !proc->identity.is_adhoc_or_unsigned;
            std::string key = proc->identity.canonical_key();
            if (!signed_bin) {
                key += "|" + endpoint.remote_ip + ":" + std::to_string(endpoint.remote_port);
            }
            const bool first_time = store_.mark_seen("net_out", key, proc->identity.exe_path);
            if (!first_time || seed_baseline_only) continue;

            AlertEvent event;
            event.timestamp_unix = now_unix();
            event.kind = AlertKind::NetOutgoing;
            event.pid = pid;
            event.ppid = proc->ppid;
            event.title = std::string(signed_bin ? "New connection: " : "New connection (unsigned): ") +
                          display_name(proc->identity.exe_path);
            event.summary = proc->identity.exe_path + " -> " + endpoint.remote_ip + ":" +
                            std::to_string(endpoint.remote_port) +
                            (signed_bin ? "" : " (unsigned)");
            event.details = "binary: " + proc->identity.exe_path +
                            "\npid: " + std::to_string(pid) +
                            "\nppid: " + std::to_string(proc->ppid) +
                            "\nremote: " + endpoint.remote_ip + ":" +
                            std::to_string(endpoint.remote_port) +
                            "\nlocal: " + endpoint.local_ip + ":" +
                            std::to_string(endpoint.local_port) +
                            "\nprotocol: " + (endpoint.tcp ? "tcp" : "udp") +
                            "\nidentity: " + proc->identity.canonical_key() +
                            "\nsha256: " + proc->identity.sha256 +
                            "\nsigned: " + (signed_bin ? "yes" : "no / ad-hoc");
            emit(event);
        }
    }
}

}  // namespace sentinel
