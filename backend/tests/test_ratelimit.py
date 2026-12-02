from app.ratelimit import RateLimiter


def test_sliding_window():
    rl = RateLimiter(3)
    assert [rl.allow("a", now=t) for t in (0, 1, 2, 3)] == [True, True, True, False]
    assert rl.allow("b", now=3)  # separate key
    assert rl.allow("a", now=61.5)  # window moved on


def test_disabled_when_zero():
    rl = RateLimiter(0)
    assert all(rl.allow("a") for _ in range(1000))
