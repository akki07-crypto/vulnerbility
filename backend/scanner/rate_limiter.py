import time
import random
import logging
import asyncio
import requests
from urllib3.exceptions import InsecureRequestWarning

# Suppress insecure request warnings if verifying SSL is set to False
requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)

logger = logging.getLogger(__name__)

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3.1 Safari/605.1.15"
]

class AsyncRateLimiter:
    """
    Asynchronous Rate Limiter using asyncio Semaphore and Lock.
    Designed for high-performance async requests with aiohttp.
    """

    def __init__(self, max_requests_per_second=20, max_concurrent=10):
        self.max_requests_per_second = max_requests_per_second
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.last_request_time = 0
        self.lock = asyncio.Lock()

    async def wait_if_needed(self):
        async with self.lock:
            now = time.time()
            gap = 1.0 / self.max_requests_per_second
            wait_time = max(0, gap - (now - self.last_request_time))
            if wait_time > 0:
                await asyncio.sleep(wait_time)
            self.last_request_time = time.time()

    async def limited_request(self, session, method, url, **kwargs):
        async with self.semaphore:
            await self.wait_if_needed()
            return await session.request(method, url, **kwargs)

class RateLimiter:
    """
    Synchronous Rate Limiter and Throttling Engine to protect against IP Bans & WAF Rate Limiting.
    Provides request wrappers with random User-Agent rotation and backoff mechanisms.
    """

    def __init__(self, min_delay=0.2, max_delay=1.0, max_retries=3, verify_ssl=False, timeout=10, max_requests_per_second=20, max_concurrent=10):
        self.min_delay = min_delay
        self.max_delay = max_delay
        self.max_retries = max_retries
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.session = requests.Session()
        self.last_request_time = 0
        
        # Async limiter integration
        self.async_limiter = AsyncRateLimiter(max_requests_per_second=max_requests_per_second, max_concurrent=max_concurrent)

    def get_random_headers(self, custom_headers=None):
        headers = {
            "User-Agent": random.choice(USER_AGENTS),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1"
        }
        if custom_headers:
            headers.update(custom_headers)
        return headers

    def _apply_rate_limit(self):
        """Calculates dynamic delay between requests to blend in with natural traffic."""
        elapsed = time.time() - self.last_request_time
        target_delay = random.uniform(self.min_delay, self.max_delay)
        if elapsed < target_delay:
            time.sleep(target_delay - elapsed)
        self.last_request_time = time.time()

    def request(self, method, url, **kwargs):
        """
        Wrapper around requests to perform rate-limited HTTP calls with retries.
        """
        self._apply_rate_limit()

        # Set defaults if not explicitly provided
        headers = self.get_random_headers(kwargs.pop('headers', None))
        kwargs.setdefault('verify', self.verify_ssl)
        kwargs.setdefault('timeout', self.timeout)
        kwargs.setdefault('allow_redirects', True)

        for attempt in range(1, self.max_retries + 1):
            try:
                response = self.session.request(method, url, headers=headers, **kwargs)
                
                # If rate limited by server or WAF (HTTP 429 or 503)
                if response.status_code in [429, 503]:
                    backoff_delay = attempt * 2.0 + random.uniform(0.5, 1.5)
                    logger.warning(f"Rate limited (Status {response.status_code}) on {url}. Backing off for {backoff_delay:.2f}s (Attempt {attempt}/{self.max_retries})")
                    time.sleep(backoff_delay)
                    continue

                return response

            except requests.RequestException as e:
                logger.debug(f"Request attempt {attempt} failed for {url}: {e}")
                if attempt == self.max_retries:
                    raise e
                time.sleep(attempt * 1.0)
        
        return None

    def get(self, url, **kwargs):
        return self.request('GET', url, **kwargs)

    def post(self, url, **kwargs):
        return self.request('POST', url, **kwargs)

    def head(self, url, **kwargs):
        return self.request('HEAD', url, **kwargs)

    async def limited_request(self, session, method, url, **kwargs):
        """Delegates async requests to the internal AsyncRateLimiter instance."""
        return await self.async_limiter.limited_request(session, method, url, **kwargs)
