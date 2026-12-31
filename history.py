from collections import deque
from threading import Lock


class PacketHistory:
    def __init__(self, capacity=500):
        self._pairs = deque(maxlen=capacity)
        self._lock = Lock()

    def record(self, source, destination):
        with self._lock:
            self._pairs.append((source, destination))

    def snapshot(self):
        with self._lock:
            return [{"Source IP": src, "Destination IP": dst} for src, dst in self._pairs]
