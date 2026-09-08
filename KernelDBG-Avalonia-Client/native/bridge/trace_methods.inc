    static std::string json_string(const std::string& value) {
        std::ostringstream out;
        out << '"';
        for (unsigned char c : value) {
            if (c == '"' || c == '\\') out << '\\' << c;
            else if (c < 32) {
                static const char digits[] = "0123456789abcdef";
                out << "\\u00" << digits[c >> 4] << digits[c & 15];
            } else out << c;
        }
        out << '"';
        return out.str();
    }

    static std::string hex_value(std::uint64_t value) {
        std::ostringstream out; out << "\"0x" << std::hex << value << '"'; return out.str();
    }

    static std::string base64(const std::vector<std::uint8_t>& bytes) {
        static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        out.reserve((bytes.size() + 2) / 3 * 4);
        for (std::size_t i = 0; i < bytes.size(); i += 3) {
            const std::uint32_t value = (bytes[i] << 16) |
                (i + 1 < bytes.size() ? bytes[i + 1] << 8 : 0) | (i + 2 < bytes.size() ? bytes[i + 2] : 0);
            out.push_back(alphabet[(value >> 18) & 63]); out.push_back(alphabet[(value >> 12) & 63]);
            out.push_back(i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=');
            out.push_back(i + 2 < bytes.size() ? alphabet[value & 63] : '=');
        }
        return out;
    }

    static bool trace_path_allowed(const std::string& path) {
        const std::string prefix = "/data/local/tmp/";
        if (path.rfind(prefix, 0) != 0 || path.size() <= prefix.size() || path.size() > 220) return false;
        const auto name = path.substr(prefix.size());
        return name != "." && name != ".." && std::all_of(name.begin(), name.end(), [](unsigned char c) {
            return std::isalnum(c) || c == '.' || c == '_' || c == '-';
        });
    }

    static std::shared_ptr<FILE> open_trace_file(const std::string& path) {
        if (!trace_path_allowed(path)) throw BridgeError(-EINVAL, "trace output must be a flat file under /data/local/tmp");
        const int fd = open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) throw BridgeError(-errno, "create trace temporary file");
        FILE* file = fdopen(fd, "w+b");
        if (!file) { const int error = errno; close(fd); throw BridgeError(-error, "open trace writer"); }
        setvbuf(file, nullptr, _IOFBF, 256 * 1024);
        return std::shared_ptr<FILE>(file, [](FILE* stream) { fclose(stream); });
    }

    static bool finish_trace_file(const std::shared_ptr<FILE>& file, const std::string& temporary, const std::string& final) {
        if (!file) return true;
        if (fflush(file.get()) != 0 || fsync(fileno(file.get())) != 0) return false;
        if (rename(temporary.c_str(), final.c_str()) != 0) return false;
        const int directory = open("/data/local/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (directory < 0) return false;
        const bool synced = fsync(directory) == 0; close(directory); return synced;
    }

    static void write_trace_event(Writer& response, const TraceEventRecord& event, bool modern) {
        response.u64(event.sequence); response.u64(event.timestamp_ns);
        response.i32(event.pid); response.i32(event.tid); response.u64(event.process_start_time);
        response.u32(event.breakpoint_id); response.u64(event.address); response.u64(event.pc); response.u64(event.sp);
        response.u32(event.stop_reason); response.u32(event.sequence_gap ? 1 : 0);
        if (modern) { response.u32(event.register_mask); response.u64(event.maps_revision); response.u64(event.thread_start_time); }
        response.u32(modern ? __builtin_popcount(event.register_mask) : AKDBG_GP_REG_COUNT);
        for (std::uint32_t reg = 0; reg < AKDBG_GP_REG_COUNT; ++reg)
            if (!modern || (event.register_mask & (1U << reg))) response.u64(event.regs[reg]);
        response.u64(event.pstate); response.u64(event.tpidr_el0);
        response.u32(static_cast<std::uint32_t>(event.snapshots.size()));
        for (const auto& snapshot : event.snapshots) {
            response.u64(snapshot.address); response.u64(snapshot.vma_start); response.u64(snapshot.vma_end);
            response.u32(snapshot.requested); response.u32(snapshot.bytes_read); response.i32(snapshot.status);
            response.string(snapshot.permissions); response.string(snapshot.path);
            if (modern) response.u64(snapshot.maps_revision);
            response.u32(static_cast<std::uint32_t>(snapshot.data.size()));
            response.bytes(snapshot.data.data(), snapshot.data.size());
        }
        if (modern) {
            response.u32(event.simd_requested);
            if (event.simd_requested) {
                response.i32(event.simd_status); response.u32(static_cast<std::uint32_t>(event.simd_registers.size()));
                response.bytes(event.simd_registers.data(), event.simd_registers.size()); response.u32(event.fpsr); response.u32(event.fpcr);
            }
            response.string(event.consistency); response.string(event.consistency_reason);
        }
    }

    static TraceEventRecord read_trace_event(Reader& reader, bool require_done = true) {
        TraceEventRecord event;
        event.sequence = reader.u64(); event.timestamp_ns = reader.u64();
        event.pid = reader.i32(); event.tid = reader.i32(); event.process_start_time = reader.u64();
        event.breakpoint_id = reader.u32(); event.address = reader.u64(); event.pc = reader.u64(); event.sp = reader.u64();
        event.stop_reason = reader.u32(); event.sequence_gap = reader.u32() != 0;
        event.register_mask = reader.u32(); event.maps_revision = reader.u64(); event.thread_start_time = reader.u64();
        const auto count = reader.u32();
        if (count != static_cast<unsigned>(__builtin_popcount(event.register_mask)) || (event.register_mask & 0x80000000U))
            throw BridgeError(-EIO, "invalid retained register mask");
        for (std::uint32_t reg = 0; reg < AKDBG_GP_REG_COUNT; ++reg)
            if (event.register_mask & (1U << reg)) event.regs[reg] = reader.u64();
        event.pstate = reader.u64(); event.tpidr_el0 = reader.u64();
        const auto snapshots = reader.u32();
        if (snapshots > 32) throw BridgeError(-EIO, "invalid retained snapshot count");
        for (std::uint32_t i = 0; i < snapshots; ++i) {
            TraceSnapshot snapshot;
            snapshot.address = reader.u64(); snapshot.vma_start = reader.u64(); snapshot.vma_end = reader.u64();
            snapshot.requested = reader.u32(); snapshot.bytes_read = reader.u32(); snapshot.status = reader.i32();
            snapshot.permissions = reader.string(); snapshot.path = reader.string(); snapshot.maps_revision = reader.u64();
            const auto length = reader.u32();
            if (length > AKDBG_MAX_READ || length != snapshot.bytes_read || length > snapshot.requested)
                throw BridgeError(-EIO, "invalid retained snapshot size");
            snapshot.data = reader.bytes(length); event.snapshots.push_back(std::move(snapshot));
        }
        event.simd_requested = reader.u32() != 0;
        if (event.simd_requested) {
            event.simd_status = reader.i32(); const auto bytes = reader.u32();
            if ((event.simd_status == 0 && bytes != 512) || (event.simd_status != 0 && bytes != 0)) throw BridgeError(-EIO, "invalid retained SIMD snapshot");
            event.simd_registers = reader.bytes(bytes); event.fpsr = reader.u32(); event.fpcr = reader.u32();
        }
        event.consistency = reader.string(); event.consistency_reason = reader.string();
        if (require_done) reader.done(); return event;
    }

    static std::string trace_event_json(const TraceEventRecord& event, bool blob_references = false) {
        std::ostringstream file;
        file << "{\"sequence\":\"" << event.sequence << "\",\"timestamp_ns\":\"" << event.timestamp_ns
             << "\",\"pid\":" << event.pid << ",\"tid\":" << event.tid
             << ",\"process_start_time_ticks\":\"" << event.process_start_time
             << "\",\"breakpoint_id\":" << event.breakpoint_id << ",\"address\":" << hex_value(event.address)
             << ",\"pc\":" << hex_value(event.pc) << ",\"sp\":" << hex_value(event.sp)
             << ",\"pstate\":" << hex_value(event.pstate) << ",\"maps_revision\":\"" << event.maps_revision
             << "\",\"system_registers\":{\"tpidr_el0\":" << hex_value(event.tpidr_el0)
             << "},\"sequence_gap\":" << (event.sequence_gap ? "true" : "false") << ",\"registers\":{";
        bool first = true;
        for (std::uint32_t i = 0; i < AKDBG_GP_REG_COUNT; ++i) {
            if (!(event.register_mask & (1U << i))) continue;
            if (!first) file << ',';
            first = false; file << "\"x" << i << "\":" << hex_value(event.regs[i]);
        }
        file << "},\"snapshots\":[";
        for (std::size_t i = 0; i < event.snapshots.size(); ++i) {
            if (i) file << ',';
            const auto& item = event.snapshots[i];
            file << "{\"address\":" << hex_value(item.address) << ",\"vma_start\":" << hex_value(item.vma_start)
                 << ",\"vma_end\":" << hex_value(item.vma_end) << ",\"requested\":" << item.requested
                 << ",\"bytes_read\":" << item.bytes_read << ",\"status\":" << item.status
                 << ",\"capture_status\":\"" << (item.bytes_read == item.requested && item.status == 0 ? "complete" : item.bytes_read ? "partial" : "failed")
                 << "\",\"consistency\":" << json_string(event.consistency) << ",\"maps_revision\":\"" << item.maps_revision
                 << "\",\"permissions\":" << json_string(item.permissions) << ",\"path\":" << json_string(item.path)
                 << ",\"consistency_reason\":" << json_string(event.consistency_reason);
            if (blob_references && !item.blob_hash.empty())
                file << ",\"blob_sha256\":" << json_string(item.blob_hash) << ",\"blob_path\":" << json_string(item.blob_path)
                     << ",\"blob_offset\":\"" << item.blob_offset << "\",\"blob_length\":" << item.bytes_read;
            else file << ",\"data_base64\":" << json_string(base64(item.data));
            file << '}';
        }
        file << "]";
        if (event.simd_requested) {
            file << ",\"simd\":{\"status\":" << event.simd_status << ",\"registers_base64\":" << json_string(base64(event.simd_registers))
                 << ",\"fpsr\":" << hex_value(event.fpsr) << ",\"fpcr\":" << hex_value(event.fpcr) << '}';
        }
        file << ",\"consistency\":" << json_string(event.consistency) << ",\"consistency_reason\":" << json_string(event.consistency_reason) << '}'; return file.str();
    }

    void update_trace_stats_locked() {
        akdbg_stats stats{}; initialize_header(stats.hdr, AKDBG_CMD_GET_STATS);
        if (ioctl(device_fd_, AKDBG_IOC_GET_STATS, &stats) == 0) {
            trace_.dropped_end = stats.dropped_events;
            if (trace_.dropped_end < trace_.dropped_start) trace_.stats_available = false;
        } else trace_.stats_available = false;
    }

    std::uint64_t dropped_delta() const {
        return trace_.dropped_end >= trace_.dropped_start ? trace_.dropped_end - trace_.dropped_start : 0;
    }

    int cleanup_trace_locked() {
        std::lock_guard<std::mutex> lock(breakpoints_mutex_);
        int failure = 0;
        for (auto id : trace_.owned_breakpoints) {
            const auto found = breakpoints_.find(id);
            if (found == breakpoints_.end()) continue;
            const int status = clear_kernel_handles(found->second, false);
            if (status != 0 && failure == 0) failure = status;
            if (found->second.handles.empty()) breakpoints_.erase(found);
        }
        for (auto it = retained_handles_.begin(); it != retained_handles_.end();) {
            if (std::find(trace_.owned_breakpoints.begin(), trace_.owned_breakpoints.end(), it->first.first) == trace_.owned_breakpoints.end()) { ++it; continue; }
            akdbg_breakpoint_clear request{}; initialize_header(request.hdr, AKDBG_CMD_CLEAR_BREAKPOINT);
            request.handle = it->second;
            const int result = ioctl(device_fd_, AKDBG_IOC_CLEAR_BREAKPOINT, &request);
            if (result == 0 || errno == ENOENT) {
                stopped_handles_.erase(it->first); handle_to_logical_.erase(it->second); it = retained_handles_.erase(it);
            } else { if (!failure) failure = -errno; ++it; }
        }
        return failure;
    }

    void finalize_trace_locked(const std::string& reason) {
        if (!trace_.active && !trace_.complete) return;
        if (trace_.active) {
            trace_.active = false; trace_.complete = true; trace_.reason = reason + (trace_.capture_failed ? ":snapshot_failed" : "");
            update_trace_stats_locked();
            if (trace_.capture_simd) {
                akdbg_capture_options options{}; initialize_header(options.hdr, AKDBG_CMD_SET_CAPTURE_OPTIONS); options.hdr.abi_version = 10;
                if (ioctl(device_fd_, AKDBG_IOC_SET_CAPTURE_OPTIONS, &options) != 0) trace_.reason += ":capture_disable_failed";
            }
        }
        const int cleanup = cleanup_trace_locked();
        if (cleanup != 0) trace_.reason = "cleanup_failed:" + std::string(std::strerror(-cleanup));
        if (trace_.page_blob && !trace_.blob_partial.empty()) {
            if (!finish_trace_file(trace_.page_blob, trace_.blob_partial, trace_.output_path + ".pages")) trace_.writer_failed = true;
            trace_.blob_partial.clear();
        }
        if (trace_.spool && !trace_.spool_partial.empty()) {
            if (!finish_trace_file(trace_.spool, trace_.spool_partial, trace_.output_path + ".events")) trace_.writer_failed = true;
            trace_.spool_partial.clear(); // Retain read handles for repeatable pagination.
        }
        if (trace_.writer) {
            try {
                const auto metadata_path = trace_.output_path + ".meta.json";
                const auto temporary = metadata_path + ".partial." + std::to_string(session_id_);
                auto metadata = open_trace_file(temporary);
                auto write = [&](const std::string& text) {
                    if (fwrite(text.data(), 1, text.size(), metadata.get()) != text.size()) throw BridgeError(-EIO, "write trace metadata");
                };
                write("{\"format\":\"kerneldbg.trace.metadata\",\"format_version\":2,\"run_id\":\"" + trace_.run_id +
                    "\",\"event_count\":" + std::to_string(trace_.event_count) + ",\"reason\":" + json_string(trace_.reason) +
                    ",\"sequence_gap\":" + (trace_.sequence_gap ? "true" : "false") + ",\"dropped_events_delta\":\"" + std::to_string(dropped_delta()) +
                    "\",\"writer_failed\":" + (trace_.writer_failed ? "true" : "false") + ",\"stats_available\":" + (trace_.stats_available ? "true" : "false") +
                    ",\"page_blob\":" + json_string(trace_.page_blob ? trace_.output_path + ".pages" : "") + ",\"maps_revisions\":");
                write_maps_history(write); write("}");
                if (!finish_trace_file(metadata, temporary, metadata_path)) trace_.writer_failed = true;
            } catch (...) { trace_.writer_failed = true; }
            // JSONL is committed last, after all referenced blobs and maps are durable.
            if (!finish_trace_file(trace_.writer, trace_.writer_partial, trace_.output_path)) trace_.writer_failed = true;
            trace_.writer.reset();
        }
    }

    void finalize_trace(const std::string& reason) {
        std::lock_guard<std::mutex> lock(trace_mutex_); finalize_trace_locked(reason);
    }

    std::uint64_t trace_memory_bytes() const { return trace_.memory_bytes + trace_.history_bytes + trace_.blob_index_bytes; }

    static std::uint64_t map_storage_bytes(const std::vector<MapRegion>& maps) {
        std::uint64_t bytes = sizeof(maps);
        for (const auto& map : maps) bytes += sizeof(map) + map.path.size() + map.permissions.size() + map.device.size();
        return bytes;
    }

    void refresh_trace_maps_locked() {
        auto maps = read_maps(selected_pid_);
        const auto bytes = map_storage_bytes(maps);
        if (trace_.maps_history.size() >= 1024 || trace_memory_bytes() + bytes > trace_.memory_quota)
            throw BridgeError(-ENOSPC, "maps_quota");
        trace_.maps = std::move(maps); ++trace_.maps_revision;
        trace_.maps_history.emplace(trace_.maps_revision, trace_.maps); trace_.history_bytes += bytes;
    }

    bool trace_address_mapped(std::uint64_t address) const {
        return std::any_of(trace_.maps.begin(), trace_.maps.end(), [address](const MapRegion& region) {
            return address >= region.start && address < region.end;
        });
    }

    static std::string trace_map_json(const MapRegion& map) {
        return "{\"start\":" + hex_value(map.start) + ",\"end\":" + hex_value(map.end) + ",\"offset\":" + hex_value(map.offset) +
            ",\"inode\":\"" + std::to_string(map.inode) + "\",\"device\":" + json_string(map.device) +
            ",\"permissions\":" + json_string(map.permissions) + ",\"path\":" + json_string(map.path) + "}";
    }

    void write_maps_history(const std::function<void(const std::string&)>& write) const {
        write("["); bool first_revision = true;
        for (const auto& [revision, maps] : trace_.maps_history) {
            if (!first_revision) write(","); first_revision = false;
            write("{\"revision\":\"" + std::to_string(revision) + "\",\"maps\":[");
            for (std::size_t i = 0; i < maps.size(); ++i) { if (i) write(","); write(trace_map_json(maps[i])); }
            write("]}");
        }
        write("]");
    }

    TraceEventRecord retained_trace_event(std::size_t index) try {
        if (trace_.retention == "memory") return trace_.events.at(index);
        if (!trace_.spool || !trace_.page_blob || index >= trace_.disk_offsets.size()) throw BridgeError(-EIO, "trace disk index unavailable");
        if (fflush(trace_.spool.get()) != 0 || fflush(trace_.page_blob.get()) != 0 ||
            fseeko(trace_.spool.get(), static_cast<off_t>(trace_.disk_offsets[index]), SEEK_SET) != 0)
            throw BridgeError(-EIO, "seek trace event");
        std::vector<std::uint8_t> data(trace_.disk_lengths[index]);
        if (fread(data.data(), 1, data.size(), trace_.spool.get()) != data.size()) throw BridgeError(-EIO, "read trace event");
        Reader reader(data); auto event = read_trace_event(reader, false);
        const auto count = reader.u32();
        if (count != event.snapshots.size()) throw BridgeError(-EIO, "invalid retained page references");
        for (auto& snapshot : event.snapshots) {
            snapshot.bytes_read = reader.u32(); snapshot.blob_offset = reader.u64(); snapshot.blob_hash = reader.string();
            snapshot.blob_path = trace_.output_path + ".pages";
            if (snapshot.bytes_read > AKDBG_MAX_READ || snapshot.bytes_read > snapshot.requested ||
                (snapshot.bytes_read != 0 && snapshot.blob_hash.size() != 64)) throw BridgeError(-EIO, "invalid retained page length");
            if (!snapshot.bytes_read) continue;
            snapshot.data.resize(snapshot.bytes_read);
            const auto bytes = pread(fileno(trace_.page_blob.get()), snapshot.data.data(), snapshot.data.size(), static_cast<off_t>(snapshot.blob_offset));
            if (bytes != static_cast<ssize_t>(snapshot.data.size()) ||
                akdbg::trace_sha256(snapshot.data.data(), snapshot.data.size()) != snapshot.blob_hash)
                throw BridgeError(-EIO, "snapshot page hash mismatch or truncated blob");
        }
        reader.done(); return event;
    } catch (...) {
        trace_.writer_failed = true;
        throw;
    }

    static std::uint64_t retained_event_bytes(const TraceEventRecord& event) {
        std::uint64_t bytes = sizeof(event) + event.simd_registers.size() + event.consistency.size() + event.consistency_reason.size();
        for (const auto& snapshot : event.snapshots)
            bytes += sizeof(snapshot) + snapshot.data.size() + snapshot.path.size() + snapshot.permissions.size() + snapshot.blob_hash.size() + snapshot.blob_path.size();
        return bytes;
    }

    bool retain_trace_event(TraceEventRecord record) {
        if (trace_.retention == "stream" && trace_.events.size() >= trace_.recent_limit) {
            // Evict only an in-memory copy; the immutable event remains available on disk.
            trace_.memory_bytes -= retained_event_bytes(trace_.events.front()); trace_.events.erase(trace_.events.begin());
        }
        if (trace_memory_bytes() + retained_event_bytes(record) > trace_.memory_quota) return false;
        if (trace_.disk_bytes > 4ULL * 1024 * 1024 * 1024) throw BridgeError(-ENOSPC, "disk_quota");
        if (trace_.spool) {
            if (!trace_.page_blob) throw BridgeError(-EIO, "snapshot page writer unavailable");
            for (auto& snapshot : record.snapshots) {
                if (snapshot.data.empty()) continue;
                snapshot.blob_hash = akdbg::trace_sha256(snapshot.data.data(), snapshot.data.size());
                snapshot.blob_path = trace_.output_path + ".pages";
                auto existing = trace_.blob_index.find(snapshot.blob_hash);
                if (existing == trace_.blob_index.end()) {
                    if (trace_memory_bytes() + 192 > trace_.memory_quota) return false;
                    if (fseeko(trace_.page_blob.get(), 0, SEEK_END) != 0) throw BridgeError(-EIO, "seek snapshot page blob");
                    const auto offset = ftello(trace_.page_blob.get());
                    if (offset < 0 || fwrite(snapshot.data.data(), 1, snapshot.data.size(), trace_.page_blob.get()) != snapshot.data.size())
                        throw BridgeError(-EIO, "write snapshot page blob");
                    snapshot.blob_offset = static_cast<std::uint64_t>(offset);
                    trace_.blob_index.emplace(snapshot.blob_hash, std::make_pair(snapshot.blob_offset, snapshot.bytes_read));
                    trace_.blob_index_bytes += 192; trace_.disk_bytes += snapshot.data.size();
                } else {
                    if (existing->second.second != snapshot.bytes_read) throw BridgeError(-EIO, "snapshot hash length mismatch");
                    snapshot.blob_offset = existing->second.first;
                }
            }
            auto metadata = record;
            for (auto& snapshot : metadata.snapshots) { snapshot.data.clear(); snapshot.bytes_read = 0; }
            Writer bytes; write_trace_event(bytes, metadata, true);
            bytes.u32(static_cast<std::uint32_t>(record.snapshots.size()));
            for (const auto& snapshot : record.snapshots) { bytes.u32(snapshot.bytes_read); bytes.u64(snapshot.blob_offset); bytes.string(snapshot.blob_hash); }
            if (fseeko(trace_.spool.get(), 0, SEEK_END) != 0) throw BridgeError(-EIO, "seek trace spool");
            const auto offset = ftello(trace_.spool.get());
            if (offset < 0 || fwrite(bytes.data().data(), 1, bytes.data().size(), trace_.spool.get()) != bytes.data().size())
                throw BridgeError(-EIO, "write trace spool");
            trace_.disk_offsets.push_back(static_cast<std::uint64_t>(offset));
            trace_.disk_lengths.push_back(static_cast<std::uint32_t>(bytes.data().size()));
            trace_.disk_bytes += bytes.data().size(); trace_.memory_bytes += 12;
        }
        if (trace_.writer) {
            const auto json = trace_event_json(record, trace_.retention != "memory") + "\n";
            if (fwrite(json.data(), 1, json.size(), trace_.writer.get()) != json.size()) throw BridgeError(-EIO, "write trace JSONL");
            trace_.disk_bytes += json.size();
            if ((trace_.event_count + 1) % 64 == 0 && fflush(trace_.writer.get()) != 0) throw BridgeError(-EIO, "flush trace JSONL");
        }
        if (trace_.retention == "hybrid")
            for (auto& snapshot : record.snapshots) { snapshot.data.clear(); snapshot.data.shrink_to_fit(); }
        trace_.memory_bytes += retained_event_bytes(record); trace_.events.push_back(std::move(record));
        ++trace_.event_count; return true;
    }

    void handle_trace_capture_and_resume(const akdbg_event& event, std::uint32_t logical_id, std::uint64_t process_start_time) {
        const auto capture_started = std::chrono::steady_clock::now();
        std::lock_guard<std::mutex> lock(trace_mutex_);
        if (!trace_.active || trace_.complete) return;
        const bool tid_ok = trace_.tids.empty() || std::find(trace_.tids.begin(), trace_.tids.end(), event.tid) != trace_.tids.end();
        const bool bp_ok = trace_.breakpoint_ids.empty() || std::find(trace_.breakpoint_ids.begin(), trace_.breakpoint_ids.end(), logical_id) != trace_.breakpoint_ids.end();
        if (!tid_ok || !bp_ok) { resume_trace_thread(logical_id, event.tid, event.handle); return; }
        TraceEventRecord record;
        record.sequence = event.sequence; record.timestamp_ns = event.timestamp_ns; record.pid = event.pid; record.tid = event.tid;
        record.process_start_time = process_start_time; record.breakpoint_id = logical_id; record.address = event.address;
        const auto thread = read_process_summary(event.tid);
        record.thread_start_time = thread ? thread->start_time_ticks : 0;
        record.pc = event.pc; record.sp = event.sp; record.stop_reason = event.stop_reason;
        record.pstate = event.pstate; record.tpidr_el0 = event.tpidr_el0;
        std::memcpy(record.regs, event.regs, sizeof(event.regs));
        record.sequence_gap = trace_.sequence_gap;
        if (trace_.first_sequence == 0) trace_.first_sequence = event.sequence;
        trace_.last_sequence = event.sequence;
        const auto binding = trace_.bindings.find(logical_id);
        record.register_mask = binding == trace_.bindings.end() ? trace_.register_mask : binding->second.register_mask;
        const auto& captures = binding == trace_.bindings.end() ? trace_.memory : binding->second.memory;
        SnapshotGroupGuard group(device_fd_, event.pid, trace_.consistency_timeout_ms);
        bool group_paused = false;
        try {
            if (trace_.consistency == "thread_group_best_effort") {
                group_paused = group.pause([&] {
                    const auto process = read_process_summary(event.pid);
                    return process && process->start_time_ticks == selected_start_time_ && event.pid == selected_pid_;
                }, [&] {
                    const auto tids = list_task_ids(event.pid);
                    for (auto tid : tids) {
                        if (tid == event.tid) continue;
                        const auto summary = read_process_summary(tid);
                        if (summary && summary->state != "T" && summary->state != "t") return false;
                    }
                    return true;
                });
                record.consistency = "unknown";
                if (!group_paused) { record.consistency_reason = group.reason(); trace_.capture_failed = true; }
            }
            if (std::find(trace_.owned_breakpoints.begin(), trace_.owned_breakpoints.end(), logical_id) == trace_.owned_breakpoints.end())
                trace_.owned_breakpoints.push_back(logical_id);
            if (trace_.capture_simd) {
                record.simd_requested = true;
                akdbg_stop_simd request{}; initialize_header(request.hdr, AKDBG_CMD_GET_STOP_SIMD); request.hdr.abi_version = 10; request.handle = event.handle;
                if (ioctl(device_fd_, AKDBG_IOC_GET_STOP_SIMD, &request) != 0) { record.simd_status = -errno; trace_.capture_failed = true; }
                else {
                    const auto* bytes = reinterpret_cast<const std::uint8_t*>(request.vregs);
                    record.simd_registers.assign(bytes, bytes + sizeof(request.vregs)); record.fpsr = request.fpsr; record.fpcr = request.fpcr;
                }
            }
            if (!trace_address_mapped(event.pc)) refresh_trace_maps_locked();
            for (const auto& capture : captures) {
                const auto address = resolve_capture_address(capture, record.regs, event.pc, event.sp, event.tpidr_el0);
                if (!trace_address_mapped(address)) refresh_trace_maps_locked();
                auto snapshot = capture_snapshot(address, capture.length ? capture.length : capture.before + capture.after, trace_.maps);
                if (snapshot.status != 0) { trace_.capture_failed = true; refresh_trace_maps_locked(); }
                record.snapshots.push_back(std::move(snapshot));
            }
            record.maps_revision = trace_.maps_revision;
            if (trace_.consistency == "thread_group_best_effort") {
                const bool valid = group_paused && group.valid();
                const bool released = group.release();
                if (valid && released) record.consistency = "thread_group_best_effort";
                else { record.consistency = "unknown"; record.consistency_reason = group.reason(); trace_.capture_failed = true; }
            }
            if (!retain_trace_event(std::move(record))) { finalize_trace_locked("memory_quota"); return; }
        } catch (const std::exception& error) {
            group.release();
            const std::string reason = error.what();
            if (reason == "maps_quota" || reason == "disk_quota" || reason == "memory_quota") finalize_trace_locked(reason);
            else { trace_.writer_failed = true; finalize_trace_locked("writer_failed:" + reason); }
            return;
        }
        trace_.capture_latency_ns = std::max(trace_.capture_latency_ns, static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - capture_started).count()));
        if (trace_.auto_continue) {
            const auto resume_started = std::chrono::steady_clock::now();
            const int status = resume_trace_thread(logical_id, event.tid, event.handle);
            trace_.resume_latency_ns = std::max(trace_.resume_latency_ns, static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - resume_started).count()));
            if (status != 0) { finalize_trace_locked("resume_failed:" + std::string(std::strerror(-status))); return; }
        }
        if (trace_.event_count >= trace_.max_events) finalize_trace_locked("max_events");
        else if (std::chrono::steady_clock::now() - trace_.started_at >= std::chrono::milliseconds(trace_.max_duration_ms))
            finalize_trace_locked("max_duration");
    }

    static TraceMemoryCapture read_capture(Reader& reader, bool modern) {
        TraceMemoryCapture capture;
        capture.kind = static_cast<TraceMemoryCapture::Kind>(reader.u32()); capture.address = reader.u64();
        capture.reg_index = reader.u32(); capture.offset = static_cast<std::int64_t>(reader.u64());
        capture.before = reader.u32(); capture.after = reader.u32(); capture.length = reader.u32();
        if (capture.kind > (modern ? TraceMemoryCapture::Kind::TpidrEl0 : TraceMemoryCapture::Kind::Pc) ||
            capture.reg_index >= AKDBG_GP_REG_COUNT || capture.length > AKDBG_MAX_READ ||
            static_cast<std::uint64_t>(capture.before) + capture.after > AKDBG_MAX_READ)
            throw BridgeError(-EINVAL, "invalid trace memory capture");
        if (modern) {
            const auto depth = reader.u32();
            if (depth > 4) throw BridgeError(-EINVAL, "pointer chain exceeds depth 4");
            for (unsigned i = 0; i < depth; ++i) capture.pointer_offsets.push_back(static_cast<std::int64_t>(reader.u64()));
        }
        return capture;
    }

    static void validate_capture_budget(const std::vector<TraceMemoryCapture>& memory) {
        std::uint64_t total = 0;
        for (const auto& capture : memory)
            total += (capture.length ? capture.length : static_cast<std::uint64_t>(capture.before) + capture.after) + capture.pointer_offsets.size() * 8;
        if (total > 4ULL * 1024 * 1024) throw BridgeError(-EINVAL, "capture profile exceeds 4 MiB read budget");
    }

    void handle_trace_session_maps(const FrameHeader& header, Reader& reader) {
        if (header.version < 10) throw BridgeError(-ENOTSUP, "trace maps history requires wire 10");
        const auto cursor = reader.u32(); const auto limit = reader.u32(); reader.done();
        if (limit == 0 || limit > 64) throw BridgeError(-EINVAL, "invalid trace maps page limit");
        std::lock_guard<std::mutex> lock(trace_mutex_);
        const auto total = trace_.maps_history.size();
        if (cursor > total) throw BridgeError(-EINVAL, "trace maps cursor exceeds total");
        auto current = trace_.maps_history.begin(); std::advance(current, cursor);
        Writer entries; std::size_t end = cursor;
        for (; current != trace_.maps_history.end() && end < cursor + limit; ++current, ++end) {
            Writer revision; revision.u64(current->first); revision.u32(static_cast<std::uint32_t>(current->second.size()));
            for (const auto& map : current->second) {
                revision.u64(map.start); revision.u64(map.end); revision.u64(map.offset); revision.u64(map.inode);
                revision.string(map.permissions); revision.string(map.device); revision.string(map.path);
            }
            if (entries.data().size() + revision.data().size() > akdbg::kMaxPayload - 16) {
                if (end == cursor) throw BridgeError(-EOVERFLOW, "single maps revision exceeds wire payload limit");
                break;
            }
            entries.bytes(revision.data().data(), revision.data().size());
        }
        Writer response; response.u32(static_cast<std::uint32_t>(total)); response.u32(static_cast<std::uint32_t>(end - cursor));
        response.u32(static_cast<std::uint32_t>(end)); response.u32(cursor); response.bytes(entries.data().data(), entries.data().size());
        send_response(header, 0, response);
    }

    void handle_start_trace_session(const FrameHeader& header, Reader& reader) {
        const bool modern = header.version >= 10;
        TraceSessionState next;
        next.max_events = reader.u32(); next.max_duration_ms = reader.u32();
        next.auto_continue = reader.u32() != 0; next.stop_on_process_exit = reader.u32() != 0;
        const auto tids = reader.u32();
        if (tids > 4096) throw BridgeError(-EINVAL, "too many trace TIDs");
        for (unsigned i = 0; i < tids; ++i) { const auto tid = reader.i32(); if (tid <= 0) throw BridgeError(-EINVAL, "invalid trace TID"); next.tids.push_back(tid); }
        const auto bps = reader.u32();
        if (bps > 64) throw BridgeError(-EINVAL, "too many trace breakpoints");
        for (unsigned i = 0; i < bps; ++i) next.breakpoint_ids.push_back(reader.u32());
        const auto captures = reader.u32();
        if (captures > 32) throw BridgeError(-EINVAL, "too many trace captures");
        for (unsigned i = 0; i < captures; ++i) next.memory.push_back(read_capture(reader, modern));
        validate_capture_budget(next.memory);
        next.output_path = reader.string();
        bool maps_on_start = true;
        if (modern) {
            next.register_mask = reader.u32(); maps_on_start = reader.u32() != 0; next.retention = reader.string();
            next.memory_quota = reader.u64(); next.recent_limit = reader.u32();
            const auto bindings = reader.u32();
            if (bindings > 64) throw BridgeError(-EINVAL, "too many capture bindings");
            for (unsigned i = 0; i < bindings; ++i) {
                const auto id = reader.u32(); TraceBreakpointCapture binding;
                binding.register_mask = reader.u32(); const auto count = reader.u32();
                if (count > 32 || (binding.register_mask & 0x80000000U)) throw BridgeError(-EINVAL, "invalid capture binding");
                for (unsigned j = 0; j < count; ++j) binding.memory.push_back(read_capture(reader, true));
                validate_capture_budget(binding.memory);
                if (!next.bindings.emplace(id, std::move(binding)).second) throw BridgeError(-EINVAL, "duplicate capture binding");
            }
            next.capture_simd = reader.u32() != 0;
            next.consistency = reader.string(); next.consistency_timeout_ms = reader.u32();
            if ((next.consistency != "thread_only" && next.consistency != "thread_group_best_effort") ||
                next.consistency_timeout_ms < 10 || next.consistency_timeout_ms > 2000) throw BridgeError(-EINVAL, "invalid consistency mode or timeout");
            if (next.consistency != "thread_only" && !(version_.feature_flags & AKDBG_FEATURE_GROUP_SNAPSHOT))
                throw BridgeError(-ENOTSUP, "kernel does not support leased group snapshots");
        }
        reader.done();
        if (next.max_events == 0 || next.max_events > 100000 || next.max_duration_ms == 0 || next.max_duration_ms > 3600000 ||
            (next.register_mask & 0x80000000U) || next.memory_quota < 1024 * 1024 || next.memory_quota > 1024ULL * 1024 * 1024 ||
            next.recent_limit == 0 || next.recent_limit > 10000 ||
            (next.retention != "memory" && next.retention != "stream" && next.retention != "hybrid"))
            throw BridgeError(-EINVAL, "invalid trace limits or retention policy");
        if (!selected_summary()) throw BridgeError(-ESRCH, "selected process exited or PID was reused");
        std::lock_guard<std::mutex> lock(trace_mutex_);
        if (trace_.active) throw BridgeError(-EBUSY, "a trace session is already active");
        if (maps_on_start) {
            next.maps = read_maps(selected_pid_); next.maps_revision = 1;
            next.maps_history.emplace(1, next.maps); next.history_bytes = map_storage_bytes(next.maps);
            if (next.history_bytes > next.memory_quota) throw BridgeError(-ENOSPC, "maps_quota");
        }
        {
            std::lock_guard<std::mutex> bp_lock(breakpoints_mutex_);
            for (const auto& [id, bp] : breakpoints_) {
                (void)bp;
                if (next.breakpoint_ids.empty() || std::find(next.breakpoint_ids.begin(), next.breakpoint_ids.end(), id) != next.breakpoint_ids.end())
                    next.owned_breakpoints.push_back(id);
            }
        }
        akdbg_stats stats{}; initialize_header(stats.hdr, AKDBG_CMD_GET_STATS);
        next.stats_available = ioctl(device_fd_, AKDBG_IOC_GET_STATS, &stats) == 0;
        next.dropped_start = next.dropped_end = stats.dropped_events;
        if (next.retention != "memory" && next.output_path.empty())
            next.output_path = "/data/local/tmp/kerneldbg_trace_" + std::to_string(session_id_) + "_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".jsonl";
        if (!next.output_path.empty()) {
            if (!trace_path_allowed(next.output_path)) throw BridgeError(-EINVAL, "invalid trace output path");
            const auto suffix = ".partial." + std::to_string(session_id_);
            next.writer_partial = next.output_path + suffix; next.writer = open_trace_file(next.writer_partial);
            if (next.retention != "memory") {
                next.spool_partial = next.output_path + ".events" + suffix; next.spool = open_trace_file(next.spool_partial);
                next.blob_partial = next.output_path + ".pages" + suffix; next.page_blob = open_trace_file(next.blob_partial);
            }
        }
        if (next.capture_simd) {
            if ((version_.feature_flags & AKDBG_FEATURE_SIMD_SNAPSHOT) == 0) throw BridgeError(-ENOTSUP, "kernel does not support SIMD capture");
            akdbg_capture_options options{}; initialize_header(options.hdr, AKDBG_CMD_SET_CAPTURE_OPTIONS); options.hdr.abi_version = 10;
            options.flags = AKDBG_CAPTURE_SIMD;
            if (ioctl(device_fd_, AKDBG_IOC_SET_CAPTURE_OPTIONS, &options) != 0) throw BridgeError(-errno, "enable SIMD capture");
        }
        next.active = true; next.started_at = std::chrono::steady_clock::now();
        next.run_id = std::to_string(session_id_) + "-" + std::to_string(next.started_at.time_since_epoch().count());
        trace_ = std::move(next);
        queue_high_watermark_.store(0); reader_latency_ns_.store(0);
        Writer response; response.u32(1); send_response(header, 0, response);
    }

    void handle_trace_session_status(const FrameHeader& header) {
        std::lock_guard<std::mutex> lock(trace_mutex_);
        if (trace_.active) update_trace_stats_locked();
        Writer response;
        response.u32(trace_.active); response.u32(trace_.complete); response.u32(static_cast<std::uint32_t>(trace_.event_count));
        response.u32(trace_.sequence_gap); response.u64(trace_.first_sequence); response.u64(trace_.last_sequence);
        response.string(trace_.reason); response.u64(dropped_delta());
        if (header.version >= 10) {
            response.u64(trace_.dropped_start); response.u64(trace_.dropped_end); response.u64(trace_.bridge_dropped);
            response.u32(trace_.writer_failed); response.u64(reader_latency_ns_.load()); response.u64(trace_.capture_latency_ns);
            response.u64(trace_.resume_latency_ns); response.u32(queue_high_watermark_.load());
            response.u64(trace_memory_bytes()); response.u64(trace_.disk_bytes); response.string(trace_.retention); response.u32(trace_.stats_available);
        }
        send_response(header, 0, response);
    }

    void handle_trace_session_events(const FrameHeader& header, Reader& reader) {
        const auto legacy_mode = reader.u32(); const auto limit = reader.u32();
        const auto cursor = header.version >= 10 ? reader.u32() : 0;
        const bool consume = header.version >= 10 && reader.u32() != 0;
        reader.done();
        if (limit == 0 || limit > 10000 || legacy_mode > 1) throw BridgeError(-EINVAL, "invalid trace event limit or mode");
        std::lock_guard<std::mutex> lock(trace_mutex_);
        const auto total = trace_.event_count;
        if (cursor > total) throw BridgeError(-EINVAL, "cursor exceeds trace event count");
        Writer records; std::size_t end = cursor;
        for (; end < std::min<std::uint64_t>(cursor + limit, total); ++end) {
            Writer event; write_trace_event(event, retained_trace_event(end), header.version >= 10);
            if (records.data().size() + event.data().size() > akdbg::kMaxPayload - 16) {
                if (end == cursor) throw BridgeError(-EOVERFLOW, "single trace event exceeds wire payload limit");
                break;
            }
            records.bytes(event.data().data(), event.data().size());
        }
        Writer response; response.u32(static_cast<std::uint32_t>(total)); response.u32(static_cast<std::uint32_t>(end - cursor));
        response.u32(static_cast<std::uint32_t>(end)); if (header.version >= 10) response.u32(cursor);
        response.bytes(records.data().data(), records.data().size());
        if (consume) trace_.consumed = std::max(trace_.consumed, end);
        send_response(header, 0, response);
    }

    void handle_trace_session_stop(const FrameHeader& header) {
        finalize_trace("stopped_by_client");
        std::lock_guard<std::mutex> lock(trace_mutex_);
        if (trace_.reason.rfind("cleanup_failed:", 0) == 0) send_error(header, -EUCLEAN, trace_.reason);
        else send_response(header, 0, Writer{});
    }

    void handle_trace_session_export(const FrameHeader& header, Reader& reader) {
        const auto output = reader.string(); reader.done();
        if (!trace_path_allowed(output)) throw BridgeError(-EINVAL, "invalid trace export path");
        std::lock_guard<std::mutex> lock(trace_mutex_);
        const auto temporary = output + ".partial." + std::to_string(session_id_);
        auto file = open_trace_file(temporary);
        auto write = [&](const std::string& text) {
            if (fwrite(text.data(), 1, text.size(), file.get()) != text.size()) throw BridgeError(-EIO, "write trace export");
        };
        write("{\"format\":\"kerneldbg.trace\",\"format_version\":2,\"architecture\":\"aarch64\",\"run\":{\"run_id\":\"" +
            trace_.run_id + "\",\"pid\":" + std::to_string(selected_pid_) + ",\"process_start_time_ticks\":\"" +
            std::to_string(selected_start_time_) + "\",\"kernel_abi\":" + std::to_string(version_.kernel_abi) +
            ",\"wire_version\":10},\"capture_profile\":{\"register_mask\":" + std::to_string(trace_.register_mask) +
            ",\"retention_policy\":" + json_string(trace_.retention) + "},\"modules\":[");
        for (std::size_t i = 0; i < trace_.maps.size(); ++i) {
            if (i) write(","); const auto& map = trace_.maps[i];
            write("{\"start\":" + hex_value(map.start) + ",\"end\":" + hex_value(map.end) + ",\"offset\":" + hex_value(map.offset) +
                ",\"path\":" + json_string(map.path) + ",\"permissions\":" + json_string(map.permissions) + ",\"inode\":\"" + std::to_string(map.inode) + "\",\"device\":" + json_string(map.device) + "}");
        }
        write("],\"maps_revisions\":"); write_maps_history(write); write(",\"events\":[");
        for (std::size_t i = 0; i < trace_.event_count; ++i) { if (i) write(","); write(trace_event_json(retained_trace_event(i))); }
        const bool complete = trace_.complete && !trace_.sequence_gap && dropped_delta() == 0 && !trace_.bridge_dropped &&
            !trace_.writer_failed && trace_.stats_available && (trace_.reason == "max_events" || trace_.reason == "max_duration" ||
                trace_.reason == "stopped_by_client" || trace_.reason == "process_exit");
        write("],\"integrity\":{\"event_count\":" + std::to_string(trace_.event_count) + ",\"sequence_gap\":" +
            (trace_.sequence_gap ? "true" : "false") + ",\"dropped_events_start\":\"" + std::to_string(trace_.dropped_start) +
            "\",\"dropped_events_end\":\"" + std::to_string(trace_.dropped_end) + "\",\"dropped_events_delta\":\"" +
            std::to_string(dropped_delta()) + "\",\"bridge_dropped_events\":\"" + std::to_string(trace_.bridge_dropped) +
            "\",\"writer_failed\":" + (trace_.writer_failed ? "true" : "false") + ",\"complete\":" + (complete ? "true" : "false") +
            ",\"reason\":" + json_string(trace_.reason) + "}}");
        if (!finish_trace_file(file, temporary, output)) throw BridgeError(-EIO, "commit trace export");
        Writer response; response.u32(static_cast<std::uint32_t>(trace_.event_count)); send_response(header, 0, response);
    }
