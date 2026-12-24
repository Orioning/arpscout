import time


class TokenBucket:
    def __init__(self, rate: float):
        if rate <= 0:
            raise ValueError("rate must be greater than zero")
        self.rate = rate
        self.capacity = max(1.0, rate)
        self.tokens = self.capacity
        self.updated = time.monotonic()

    def wait(self) -> None:
        while True:
            now = time.monotonic()
            elapsed = now - self.updated
            self.updated = now
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return
            time.sleep(min(0.05, (1.0 - self.tokens) / self.rate))
