"use strict";

class SlidingWindowRateLimiter {
  constructor(maxBytes, windowMs, now = Date.now) {
    if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
      throw new TypeError("maxBytes must be positive");
    }
    if (!Number.isFinite(windowMs) || windowMs <= 0) {
      throw new TypeError("windowMs must be positive");
    }

    this.maxBytes = maxBytes;
    this.windowMs = windowMs;
    this.now = now;
    this.entries = [];
    this.head = 0;
    this.totalBytes = 0;
  }

  tryConsume(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) {
      throw new TypeError("bytes must be a non-negative number");
    }

    const now = this.now();
    this.prune(now);
    if (this.totalBytes + bytes > this.maxBytes) return false;
    this.record(bytes, now);
    return true;
  }

  // TCP can split a segment to use the remaining whole-byte budget.
  consumeUpTo(bytes) {
    if (!Number.isSafeInteger(bytes) || bytes < 0) {
      throw new TypeError("bytes must be a non-negative integer");
    }
    const now = this.now();
    this.prune(now);
    const granted = Math.min(bytes, Math.floor(this.maxBytes - this.totalBytes));
    this.record(granted, now);
    return granted;
  }

  get nextExpiryDelayMs() {
    const first = this.entries[this.head];
    return first ? Math.max(0, first.timestamp + this.windowMs - this.now()) : 0;
  }

  record(bytes, now) {
    if (bytes > 0) {
      // Date.now has millisecond precision. Bytes accepted at the same
      // timestamp expire together, so one entry preserves the exact limit.
      const last = this.entries[this.entries.length - 1];
      if (last && last.timestamp === now) last.bytes += bytes;
      else this.entries.push({ timestamp: now, bytes });
      this.totalBytes += bytes;
    }
  }

  prune(now = this.now()) {
    const cutoff = now - this.windowMs;
    while (
      this.head < this.entries.length &&
      this.entries[this.head].timestamp <= cutoff
    ) {
      this.totalBytes -= this.entries[this.head].bytes;
      this.head++;
    }

    if (this.head === this.entries.length) {
      this.entries.length = 0;
      this.head = 0;
      // Nothing is in the window, so the total is exactly zero. Resetting it
      // stops floating-point error from fractional byte counts accumulating.
      this.totalBytes = 0;
    } else if (this.head >= 1024 && this.head * 2 >= this.entries.length) {
      this.entries = this.entries.slice(this.head);
      this.head = 0;
    }
  }

  get usage() {
    this.prune();
    return this.totalBytes;
  }
}

module.exports = {
  SlidingWindowRateLimiter,
};
