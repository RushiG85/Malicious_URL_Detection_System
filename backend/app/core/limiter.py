# backend/app/core/limiter.py
"""
Single authoritative rate-limiter instance.

Both main.py and routes.py import from here so there is never more than one
Limiter object in the process — which is what slowapi requires to enforce limits
correctly via app.state.limiter.
"""

from slowapi import Limiter
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address, default_limits=["120/minute"])
