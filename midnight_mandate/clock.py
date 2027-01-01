"""Injectable trusted clock.

Per MM-JOURNAL/0.2-draft section 3: "Time is integer UTC epoch seconds from
an injectable trusted clock in the simulator; production clock and ledger
ordering are G1 questions."  Callers never supply their own time (this is
what fixes F22/F23 from the R01 source audit: "Caller supplies both budget
period k and current time now" / "Expiry decisions use caller-supplied
time").
"""


class TrustedClock:
    def __init__(self, start: int = 0):
        if start < 0:
            raise ValueError("clock cannot start negative")
        self._t = start

    def now(self) -> int:
        return self._t

    def advance(self, seconds: int) -> int:
        if seconds < 0:
            raise ValueError("clock cannot move backward")
        self._t += seconds
        return self._t

    def set(self, t: int) -> int:
        if t < self._t:
            raise ValueError("clock cannot move backward")
        self._t = t
        return self._t


class PersistentClock:
    """Trusted clock persisted in the coordinator DB so separate processes
    (CLI calls, web requests) share one monotonic time."""

    def __init__(self, conn, start: int = 20):
        self._conn = conn
        conn.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('clock', ?)", (str(start),))

    def now(self) -> int:
        return int(self._conn.execute("SELECT value FROM meta WHERE key='clock'").fetchone()[0])

    def advance(self, seconds: int) -> int:
        if seconds < 0:
            raise ValueError("clock cannot move backward")
        self._conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) + ? WHERE key='clock'", (seconds,))
        return self.now()
