# settings.py - add this configuration

# IP Geolocation Settings
IPINFO_API_KEY = 'your_api_key_here'  # Optional: get from ipinfo.io

# Cache settings for geolocation
CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.redis.RedisCache',
        'LOCATION': 'redis://127.0.0.1:6379/1',
    }
}

# Rate limiting settings for geolocation API
GEO_API_RATE_LIMIT = 1000  # requests per hour



# settings.py - add rate limiting configuration

# Rate Limiting Settings
RATELIMIT_ENABLE = True
RATELIMIT_USE_CACHE = 'default'
RATELIMIT_CACHE_PREFIX = 'rl'

# Different rate limits for different user types
RATELIMIT_RATES = {
    'login': '5/m',  # 5 per minute for anonymous
    'authenticated': '10/m',  # 10 per minute for authenticated
    'sensitive': '3/h',  # 3 per hour for sensitive operations
}

# Custom rate limit keys
def get_rate_limit_key(group, request):
    """Custom function to determine rate limit based on user authentication"""
    if request.user.is_authenticated:
        return 'authenticated'
    return 'login'

# Middleware for rate limiting (optional)
MIDDLEWARE = [
    # ... existing middleware ...
    'django_ratelimit.middleware.RatelimitMiddleware',
]

# Ratelimit middleware settings
RATELIMIT_VIEW_RATE = get_rate_limit_key
RATELIMIT_VIEW_METHOD = ['POST', 'GET']



# settings.py - add Celery configuration

# Celery Configuration
CELERY_BROKER_URL = 'redis://localhost:6379/0'
CELERY_RESULT_BACKEND = 'redis://localhost:6379/0'
CELERY_ACCEPT_CONTENT = ['json']
CELERY_TASK_SERIALIZER = 'json'
CELERY_RESULT_SERIALIZER = 'json'
CELERY_TIMEZONE = TIME_ZONE

# Celery Beat Schedule (for periodic tasks)
from celery.schedules import crontab

CELERY_BEAT_SCHEDULE = {
    'detect-suspicious-ips-hourly': {
        'task': 'ip_tracking.tasks.detect_suspicious_ips',
        'schedule': crontab(minute=0),  # Run every hour at minute 0
    },
    'cleanup-old-suspicious-ips-daily': {
        'task': 'ip_tracking.tasks.cleanup_old_suspicious_ips',
        'schedule': crontab(hour=2, minute=0),  # Run daily at 2 AM
    },
}
