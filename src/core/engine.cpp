#include "core/engine.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>

namespace sentinel {
namespace {

constexpr int64_t kScanIntervalSeconds = 2;

// Queue-specific key for detecting re-entrant stop() from the engine queue.
int kQueueKey;

std::string default_canary_path() {
    if (const char* disabled = std::getenv("SENTINEL_DISABLE_CANARY");
        disabled && std::string(disabled) == "1") {
        return {};
    }
    const char* home = std::getenv("HOME");
    if (!home || !*home) return {};
    const std::string ssh = std::string(home) + "/.ssh";
    std::error_code ec;
    if (!std::filesystem::is_directory(ssh, ec)) return {};
    return ssh + "/id_ed25519_canary";
}

int64_t now_unix() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

}  // namespace

Engine::Engine(const std::string& db_path)
    : store_(db_path),
      net_(store_, inspector_),
      fs_(store_, [this](const AlertEvent& event) { emit(event); }),
      dns_(store_, [this](const AlertEvent& event) { emit(event); }),
      canary_(inspector_, [this](const AlertEvent& event) { emit(event); }) {}

Engine::~Engine() {
    stop();
}

void Engine::emit(const AlertEvent& event) {
    AlertEvent stamped = event;
    if (stamped.timestamp_unix == 0) stamped.timestamp_unix = now_unix();
    store_.record_event(stamped);
    if (callback_) callback_(stamped);
}

void Engine::tick(void* context) {
    auto* self = static_cast<Engine*>(context);
    self->net_.scan_once(false, [self](const AlertEvent& event) { self->emit(event); });
}

void Engine::start(Callback on_alert) {
    if (running_.exchange(true)) return;
    callback_ = std::move(on_alert);
    queue_ = dispatch_queue_create("local.sentinel.engine", DISPATCH_QUEUE_SERIAL);
    dispatch_queue_set_specific(queue_, &kQueueKey, this, nullptr);

    const bool first_run = store_.get_meta("baseline_done") != "1";
    if (first_run) {
        net_.scan_once(true, [](const AlertEvent&) {});
        fs_.seed_paths(default_watch_paths());
        dns_.poll_now();
        store_.set_meta("baseline_done", "1");
    }

    fs_.start(default_watch_paths(), queue_);
    dns_.start(queue_);
    canary_.start(default_canary_path(), queue_);

    // Populate the network snapshot right away instead of waiting one tick.
    dispatch_async_f(queue_, this, [](void* context) {
        auto* self = static_cast<Engine*>(context);
        if (!self->running_) return;
        self->net_.scan_once(false, [self](const AlertEvent& event) { self->emit(event); });
        self->refresh_overview_now();
    });

    timer_ = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue_);
    dispatch_source_set_timer(timer_,
                              dispatch_time(DISPATCH_TIME_NOW, kScanIntervalSeconds * NSEC_PER_SEC),
                              static_cast<uint64_t>(kScanIntervalSeconds) * NSEC_PER_SEC,
                              500ull * NSEC_PER_MSEC);
    dispatch_source_set_event_handler_f(timer_, &Engine::tick);
    dispatch_set_context(timer_, this);
    dispatch_resume(timer_);
}

void Engine::stop() {
    running_ = false;
    if (timer_) {
        dispatch_source_cancel(timer_);
        dispatch_release(timer_);
        timer_ = nullptr;
    }
    fs_.stop();
    dns_.stop();
    canary_.stop();
    dispatch_queue_t queue = queue_;
    queue_ = nullptr;
    callback_ = nullptr;
    if (!queue) return;
    // Drain queued work before releasing, unless we are already on that queue.
    if (dispatch_get_specific(&kQueueKey)) {
        dispatch_release(queue);
        return;
    }
    dispatch_sync_f(queue, nullptr, [](void*) {});
    dispatch_release(queue);
}

void Engine::scan_network_now() {
    net_.scan_once(false, [this](const AlertEvent& event) { emit(event); });
}

std::shared_ptr<const std::vector<GuardedItem>> Engine::guarded_snapshot() const {
    std::lock_guard<std::mutex> lock(overview_mutex_);
    return guarded_;
}

std::shared_ptr<const PostureSnapshot> Engine::posture_snapshot() const {
    std::lock_guard<std::mutex> lock(overview_mutex_);
    return posture_;
}

void Engine::refresh_overview_now() {
    auto guarded = std::make_shared<std::vector<GuardedItem>>(
        collect_guarded_items(store_, inspector_));
    auto posture = std::make_shared<PostureSnapshot>(
        collect_posture(canary_.active(), store_.get_meta("baseline_done") == "1"));
    std::lock_guard<std::mutex> lock(overview_mutex_);
    guarded_ = std::move(guarded);
    posture_ = std::move(posture);
}

void Engine::refresh_overview_async(std::function<void()> on_done) {
    if (!running_) {
        refresh_overview_now();
        if (on_done) on_done();
        return;
    }
    struct Context {
        Engine* self;
        std::function<void()> done;
    };
    auto* context = new Context{this, std::move(on_done)};
    dispatch_async_f(queue_, context, [](void* raw) {
        auto* ctx = static_cast<Context*>(raw);
        if (ctx->self->running_) {
            ctx->self->refresh_overview_now();
            if (ctx->done) ctx->done();
        }
        delete ctx;
    });
}

void Engine::rebaseline_now() {
    store_.clear_baselines();
    net_.scan_once(true, [](const AlertEvent&) {});
    fs_.seed_paths(default_watch_paths());
    dns_.poll_now();
    store_.set_meta("baseline_done", "1");
    refresh_overview_now();
}

void Engine::rebaseline(std::function<void()> on_done) {
    if (!running_) {
        rebaseline_now();
        if (on_done) on_done();
        return;
    }
    struct Context {
        Engine* self;
        std::function<void()> done;
    };
    auto* context = new Context{this, std::move(on_done)};
    dispatch_async_f(queue_, context, [](void* raw) {
        auto* ctx = static_cast<Context*>(raw);
        if (ctx->self->running_) {
            ctx->self->rebaseline_now();
            if (ctx->done) ctx->done();
        }
        delete ctx;
    });
}

}  // namespace sentinel
