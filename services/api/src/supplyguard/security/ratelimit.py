from functools import lru_cache

import redis

from supplyguard.config import get_settings


@lru_cache
def get_redis() -> redis.Redis:
    return redis.Redis.from_url(get_settings().redis_url, socket_timeout=2)


class RateLimited(Exception):
    def __init__(self, retry_after: int) -> None:
        self.retry_after = retry_after


def hit(bucket: str, key: str, limit: tuple[int, int]) -> None:
    """Fixed-window counter. Raises RateLimited once `limit[0]` hits occur in `limit[1]` s."""
    max_hits, window = limit
    redis_key = f"rl:{bucket}:{key}"
    pipe = get_redis().pipeline()
    pipe.incr(redis_key)
    pipe.expire(redis_key, window, nx=True)
    pipe.ttl(redis_key)
    count, _, ttl = pipe.execute()
    if count > max_hits:
        raise RateLimited(retry_after=max(int(ttl), 1))
