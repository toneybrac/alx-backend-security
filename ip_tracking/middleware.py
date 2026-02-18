import logging
import requests
from django.http import HttpResponseForbidden
from django.utils import timezone
from django.core.cache import cache
from ip_tracking.models import RequestLog, BlockedIP
import json
import time

logger = logging.getLogger(__name__)

class IPLoggingMiddleware:
    """
    Middleware to log IP addresses, timestamps, and request paths.
    """
    
    def __init__(self, get_response):
        """
        Initialize the middleware.
        """
        self.get_response = get_response
    
    def __call__(self, request):
        """
        Process the request and log the details.
        """
        # Check if IP is blocked
        if self._is_ip_blocked(request):
            return HttpResponseForbidden("Access Denied: Your IP address has been blocked.")
        
        # Process the request first to get the response
        response = self.get_response(request)
        
        # Log the request details with geolocation
        self._log_request(request)
        
        return response
    
    def _get_client_ip(self, request):
        """
        Extract the client IP address from the request.
        Handles proxy servers by checking HTTP_X_FORWARDED_FOR.
        """
        # Try multiple headers to get the real IP
        forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if forwarded_for:
            # HTTP_X_FORWARDED_FOR can contain multiple IPs, take the first one
            ip = forwarded_for.split(',')[0].strip()
        else:
            ip = request.META.get('HTTP_X_REAL_IP')
            if not ip:
                ip = request.META.get('REMOTE_ADDR', '')
        return ip
    
    def _is_ip_blocked(self, request):
        """
        Check if the client IP is in the blocked list.
        """
        ip_address = self._get_client_ip(request)
        
        # Check private/local IPs (don't block them)
        if ip_address.startswith(('127.', '10.', '192.168.', '172.')):
            return False
            
        return BlockedIP.objects.filter(ip_address=ip_address).exists()
    
    def _get_geolocation(self, ip_address):
        """
        Get geolocation data for an IP address using ipapi.co free API.
        Uses cache to avoid repeated API calls.
        """
        # Skip geolocation for private IPs
        if ip_address.startswith(('127.', '10.', '192.168.', '172.', '::1')):
            return None, None
        
        # Check cache first (24 hours)
        cache_key = f'geolocation_{ip_address}'
        cached_data = cache.get(cache_key)
        
        if cached_data:
            return cached_data.get('country'), cached_data.get('city')
        
        try:
            # Use ipapi.co free service (no API key needed for basic info)
            # You can also use other services like ipinfo.io, ipgeolocation.io
            response = requests.get(
                f'https://ipapi.co/{ip_address}/json/',
                timeout=2,
                headers={
                    'User-Agent': 'DjangoIPMiddleware/1.0'
                }
            )
            
            if response.status_code == 200:
                data = response.json()
                country = data.get('country_name')
                city = data.get('city')
                
                # Cache for 24 hours (86400 seconds)
                cache.set(cache_key, {'country': country, 'city': city}, 86400)
                
                return country, city
                
        except requests.exceptions.Timeout:
            logger.warning(f"Geolocation API timeout for IP: {ip_address}")
        except requests.exceptions.RequestException as e:
            logger.error(f"Error getting geolocation for {ip_address}: {str(e)}")
        except Exception as e:
            logger.error(f"Unexpected error getting geolocation: {str(e)}")
        
        return None, None
    
    def _log_request(self, request):
        """
        Log the request details to the database with geolocation.
        """
        try:
            ip_address = self._get_client_ip(request)
            
            # Skip logging for certain paths if needed (optional)
            skip_paths = ['/health/', '/favicon.ico', '/static/', '/media/']
            if any(request.path.startswith(path) for path in skip_paths):
                return
            
            # Get geolocation data (can be None for private IPs)
            country, city = self._get_geolocation(ip_address)
            
            # Create log entry
            RequestLog.objects.create(
                ip_address=ip_address,
                path=request.path[:255],  # Truncate if too long
                user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
                method=request.method,
                country=country,
                city=city
            )
            
            # Debug logging
            logger.debug(f"Logged: {ip_address} - {country} - {city} - {request.method} {request.path}")
            
        except Exception as e:
            logger.error(f"Error logging request: {str(e)}")
