"""Classification of API failures. Errors carry a category and status, never a message."""

from __future__ import annotations

import random
from enum import Enum


class Category(str, Enum):
    UNAUTHORIZED = "Unauthorized"
    FORBIDDEN = "Forbidden"
    NOT_FOUND = "NotFound"
    EXPIRED = "ResourceVersionExpired"
    THROTTLED = "Throttled"
    SERVER = "ServerError"
    CONNECTION = "ConnectionLost"
    REJECTED = "Rejected"  # for example logs of a container that has not started


_BY_STATUS = {
    401: Category.UNAUTHORIZED,
    403: Category.FORBIDDEN,
    404: Category.NOT_FOUND,
    410: Category.EXPIRED,
    429: Category.THROTTLED,
}


class ApiError(Exception):
    def __init__(self, category: Category, status: int | None = None, retry_after: float | None = None) -> None:
        super().__init__(category.value)
        self.category = category
        self.status = status
        self.retry_after = retry_after

    @classmethod
    def from_status(cls, status: int, retry_after: str | None = None) -> ApiError:
        category = _BY_STATUS.get(status) or (Category.SERVER if status >= 500 else Category.REJECTED)
        try:
            wait = min(30.0, max(0.0, float(retry_after))) if retry_after else None
        except ValueError:
            wait = None
        return cls(category, status, wait)


# A restarting API server can refuse with 403 before it has loaded its permission
# rules, and a restarting kubelet can answer 404 for a pod it runs. A refusal of
# something that already worked is therefore retried this often.
FORBIDDEN_RETRIES = 6


def backoff(failures: int, retry_after: float | None = None, ceiling: float = 10.0) -> float:
    delay = min(ceiling, 0.5 * 2.0 ** min(failures, 8)) * random.uniform(0.8, 1.2)  # noqa: S311
    return max(delay, retry_after or 0.0)
