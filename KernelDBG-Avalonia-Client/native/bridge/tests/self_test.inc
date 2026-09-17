    static int self_test() {
        auto require = [](bool condition, const char* message) { if (!condition) throw std::runtime_error(message); };
        int sockets[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) return 1;
        try {
            const auto process_context = read_file("/proc/thread-self/attr/current", 4096);
            const auto socket_context = read_file("/proc/thread-self/attr/sockcreate", 4096);
            const auto socket_name = "kerneldbg_native_socket_" + std::to_string(getpid());
            const int server = create_server(socket_name);
            require(server >= 0, "ADB listening socket creation failed");
            require(read_file("/proc/thread-self/attr/current", 4096) == process_context,
                "ADB socket creation changed the bridge process context");
            require(read_file("/proc/thread-self/attr/sockcreate", 4096) == socket_context,
                "ADB socket creation did not restore sockcreate context");
            const int client = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            require(client >= 0, "ADB socket client fixture failed");
            sockaddr_un address{}; address.sun_family = AF_UNIX;
            std::memcpy(address.sun_path + 1, socket_name.data(), socket_name.size());
            require(connect(client, reinterpret_cast<sockaddr*>(&address),
                static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + socket_name.size())) == 0,
                "ADB socket client connection failed");
            if (getuid() == 0 && !process_context.empty()) {
                char peer_context[4096]{}; socklen_t length = sizeof(peer_context) - 1;
                require(getsockopt(client, SOL_SOCKET, SO_PEERSEC, peer_context, &length) == 0,
                    "Cannot query ADB socket security label");
                require(std::string(peer_context) == kAdbSocketContext, "ADB socket has the wrong SELinux label");
            }
            close(client); close(server);
            akdbg_version version{}; version.kernel_abi = AKDBG_ABI_VERSION;
            BridgeSession session(sockets[0], -1, version, {}, 123);
            session.wire_version_ = 10;
            session.trace_.complete = true;
            session.trace_.dropped_start = 200; session.trace_.dropped_end = 203;
            require(session.dropped_delta() == 3, "drop counter must subtract session baseline");
            session.trace_.sequence_gap = true;
            session.trace_.max_events = 5000;
            const auto started = std::chrono::steady_clock::now();
            for (unsigned i = 0; i < 5000; ++i) {
                TraceEventRecord event; event.sequence = i + 1; event.pid = getpid(); event.tid = getpid();
                event.register_mask = 3; event.regs[0] = UINT64_MAX - i; event.regs[1] = i;
                event.pstate = 0x60000000; event.tpidr_el0 = 0x123400;
                event.sequence_gap = i == 2;
                require(session.retain_trace_event(std::move(event)), "memory trace unexpectedly reached quota");
            }
            auto page = [&](unsigned cursor, unsigned limit, bool consume, unsigned wire) {
                Writer request; request.u32(0); request.u32(limit);
                if (wire >= 10) { request.u32(cursor); request.u32(consume); }
                Reader reader(request.data()); FrameHeader header{};
                header.command = static_cast<std::uint16_t>(Command::TraceSessionEvents); header.version = wire; header.request_id = 1;
                session.handle_trace_session_events(header, reader);
                IncomingFrame response; require(receive_frame(sockets[1], &response), "cannot read trace page response");
                return response.payload;
            };
            const auto first = page(10, 7, true, 10);
            require(first == page(10, 7, false, 10), "cursor read changed after consumption");
            auto bytes = page(0, 10, false, 10); Reader reader(bytes);
            require(reader.u32() == 5000 && reader.u32() == 10 && reader.u32() == 10 && reader.u32() == 0,
                "export from cursor zero must include already consumed events");
            auto legacy = page(0, 3, false, 9); Reader legacy_reader(legacy);
            require(legacy_reader.u32() == 5000 && legacy_reader.u32() == 3, "wire 9 compatibility");
            require(session.trace_.sequence_gap, "later contiguous events cleared a sticky gap");
            MapRegion map; map.start = 0x10000000000ULL; map.end = map.start + 0x1000;
            map.offset = 0x4000; map.inode = 123; map.device = "00:05"; map.path = "/memfd:jit (deleted)"; map.permissions = "r-xp";
            session.trace_.maps_history.emplace(1, std::vector<MapRegion>{map});
            map.start += 0x10000; map.end += 0x10000;
            session.trace_.maps_history.emplace(2, std::vector<MapRegion>{map});
            Writer map_request; map_request.u32(1); map_request.u32(1); Reader map_reader(map_request.data());
            FrameHeader map_header{}; map_header.version = 10; map_header.request_id = 1; map_header.command = static_cast<std::uint16_t>(Command::TraceSessionMaps);
            session.handle_trace_session_maps(map_header, map_reader);
            IncomingFrame map_response; require(receive_frame(sockets[1], &map_response), "maps response missing");
            Reader maps(map_response.payload);
            require(maps.u32() == 2 && maps.u32() == 1 && maps.u32() == 2 && maps.u32() == 1 && maps.u64() == 2 && maps.u32() == 1,
                "maps history pagination incorrect");
            require(maps.u64() == map.start && maps.u64() == map.end && maps.u64() == 0x4000 && maps.u64() == 123,
                "maps region identity corrupted");
            TraceMemoryCapture capture; capture.length = AKDBG_MAX_READ;
            validate_capture_budget(std::vector<TraceMemoryCapture>(16, capture));
            bool rejected_budget = false;
            try { validate_capture_budget(std::vector<TraceMemoryCapture>(17, capture)); }
            catch (const BridgeError&) { rejected_budget = true; }
            require(rejected_budget, "oversized event capture profile accepted");
            require(!trace_path_allowed("/data/local/tmp/../bad"), "path traversal accepted");
            require(!trace_path_allowed("/system/trace.json"), "root arbitrary write accepted");
            require(akdbg::trace_sha256(nullptr, 0) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA256 empty vector");
            const std::string abc = "abc";
            require(akdbg::trace_sha256(reinterpret_cast<const std::uint8_t*>(abc.data()), abc.size()) ==
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA256 abc vector");
            const std::string million(1000000, 'a');
            require(akdbg::trace_sha256(reinterpret_cast<const std::uint8_t*>(million.data()), million.size()) ==
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", "SHA256 million-a vector");
            require(base64({0, 255, 16, 1}) == "AP8QAQ==", "snapshot base64 encoding mismatch");
            require(json_string("a\"b\n") == "\"a\\\"b\\u000a\"", "JSON escaping mismatch");
            for (const auto& policy : {"stream", "hybrid"}) {
                const auto output = "/data/local/tmp/kerneldbg_native_test_" + std::to_string(getpid()) + "_" + policy;
                TraceSessionState state;
                state.retention = policy; state.recent_limit = 3; state.output_path = output;
                state.spool_partial = output + ".partial"; state.spool = open_trace_file(state.spool_partial);
                state.blob_partial = output + ".pages.partial"; state.page_blob = open_trace_file(state.blob_partial);
                session.trace_ = std::move(state);
                for (unsigned i = 0; i < 50; ++i) {
                    TraceEventRecord event; event.sequence = i + 1;
                    TraceSnapshot snapshot; snapshot.address = 0x1000; snapshot.requested = snapshot.bytes_read = 4096;
                    snapshot.data.resize(4096, static_cast<std::uint8_t>(i % 5)); event.snapshots.push_back(std::move(snapshot));
                    require(session.retain_trace_event(std::move(event)), "retained disk event failed");
                }
                require(session.retained_trace_event(0).snapshots[0].data[0] == 0, "first streamed snapshot unavailable");
                require(session.retained_trace_event(49).snapshots[0].data[0] == 4, "last streamed snapshot unavailable");
                require(session.trace_.retention != "stream" || session.trace_.events.size() == 3, "stream recent window unbounded");
                require(session.trace_.retention != "hybrid" || session.trace_.events[0].snapshots[0].data.empty(), "hybrid retains snapshot bytes");
                require(fflush(session.trace_.page_blob.get()) == 0, "flush blob before corruption test");
                const std::uint8_t corrupt = 0xff;
                require(pwrite(fileno(session.trace_.page_blob.get()), &corrupt, 1, 0) == 1, "write corruption fixture");
                bool rejected_corruption = false;
                try { session.retained_trace_event(0); }
                catch (const BridgeError&) { rejected_corruption = true; }
                require(rejected_corruption, "corrupt page blob was accepted");
                require(session.trace_.writer_failed, "page corruption did not invalidate session integrity");
                require(session.trace_.blob_index.size() == 5, "SHA256 page dedup failed");
                require(finish_trace_file(session.trace_.page_blob, session.trace_.blob_partial, output + ".pages"), "page blob commit failed");
                session.trace_.page_blob.reset(); unlink((output + ".pages").c_str());
                require(finish_trace_file(session.trace_.spool, session.trace_.spool_partial, output), "atomic trace commit failed");
                session.trace_.spool.reset(); unlink(output.c_str());
            }
            const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - started).count();
            int healthy_sockets[2];
            require(socketpair(AF_UNIX, SOCK_STREAM, 0, healthy_sockets) == 0, "healthy socket fixture failed");
            {
                BridgeSession healthy(healthy_sockets[0], -1, version, {}, 455);
                require(healthy.start_disconnect_watchdog(), "healthy watchdog start failed");
                usleep(2700000); // Longer than the shutdown grace period, with a healthy peer.
                require(!healthy.stopping_.load(), "watchdog timed out a healthy long operation");
                healthy.stop();
            }
            close(healthy_sockets[0]); close(healthy_sockets[1]);
            int watchdog_sockets[2];
            require(socketpair(AF_UNIX, SOCK_STREAM, 0, watchdog_sockets) == 0, "watchdog socket fixture failed");
            const auto child = fork();
            require(child >= 0, "watchdog child fork failed");
            if (child == 0) {
                close(watchdog_sockets[1]);
                BridgeSession stalled(watchdog_sockets[0], -1, version, {}, 456);
                if (!stalled.start_disconnect_watchdog()) _exit(22);
                stalled.worker_thread_ = std::thread([] { for (;;) usleep(100000); });
                while (!stalled.stopping_.load()) usleep(1000);
                stalled.stop(); // Deliberately blocked joining the simulated stuck worker.
                _exit(23);
            }
            close(watchdog_sockets[0]); close(watchdog_sockets[1]);
            int child_status = 0;
            bool child_exited = false;
            const auto watchdog_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (std::chrono::steady_clock::now() < watchdog_deadline) {
                if (waitpid(child, &child_status, WNOHANG) == child) { child_exited = true; break; }
                usleep(10000);
            }
            if (!child_exited) { kill(child, SIGKILL); waitpid(child, &child_status, 0); }
            require(child_exited && WIFEXITED(child_status) && WEXITSTATUS(child_status) == 21,
                "disconnect watchdog did not terminate a stuck cleanup within 5 seconds");
            std::cout << "native trace tests passed: isolated ADB socket label/context restoration, wire9/10, 5000 events, cursor replay/consume/export, sticky gap, drop delta, base64, safe paths, stream/hybrid, SHA256 vectors/page dedup, fsync/rename, healthy/stalled disconnect watchdog; synthetic_elapsed_us=" << elapsed << '\n';
            close(sockets[1]);
        } catch (const std::exception& error) {
            std::cerr << "native trace regression failed: " << error.what() << '\n'; close(sockets[0]); close(sockets[1]); return 1;
        }
        close(sockets[0]); return 0;
    }
