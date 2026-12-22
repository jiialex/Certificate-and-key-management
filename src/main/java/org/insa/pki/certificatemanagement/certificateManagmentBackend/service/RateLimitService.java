package org.insa.pki.certificatemanagement.certificateManagmentBackend.service;

import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class RateLimitService {

    private static final int MAX_FAILS = 5;
    private static final Duration WINDOW = Duration.ofMinutes(10);
    private static final Duration BLOCK_DURATION = Duration.ofMinutes(30);

    private record FailRecord(int count, Instant windowStart) {}

    private final ConcurrentHashMap<String, FailRecord> failMap = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Instant> blockMap = new ConcurrentHashMap<>();

    public boolean isAllowed(String key) {
        Instant blockedUntil = blockMap.get(key);
        if (blockedUntil == null) return true;
        if (Instant.now().isAfter(blockedUntil)) {
            blockMap.remove(key);
            return true;
        }
        return false;
    }

    public void loginFailed(String key) {
        Instant now = Instant.now();

        failMap.compute(key, (k, record) -> {
            if (record == null || now.isAfter(record.windowStart().plus(WINDOW))) {
                return new FailRecord(1, now);
            }
            return new FailRecord(record.count() + 1, record.windowStart());
        });

        FailRecord record = failMap.get(key);
        if (record != null && record.count() >= MAX_FAILS) {
            blockMap.put(key, Instant.now().plus(BLOCK_DURATION));
            failMap.remove(key);
        }
    }

    public void loginSucceeded(String key) {
        failMap.remove(key);
        blockMap.remove(key);
    }

    public void clearBlock(String ip) {
        if (ip == null || ip.isBlank()) return;
        blockMap.entrySet().removeIf(e -> e.getKey().startsWith(ip));
        failMap.entrySet().removeIf(e -> e.getKey().startsWith(ip));
    }

    public long getRemainingBlockSeconds(String key) {
        Instant blockedUntil = blockMap.get(key);
        if (blockedUntil == null) return 0;
        long seconds = Duration.between(Instant.now(), blockedUntil).getSeconds();
        return Math.max(seconds, 0);
    }

    public Duration getBlockDuration() {
        return BLOCK_DURATION;
    }
}