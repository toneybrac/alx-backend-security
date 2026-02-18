# ip_tracking/middleware.py
import logging
import requests
import json
from django.http import HttpResponseForbidden
from django.utils import timezone
from django.utils.deprecation import MiddlewareMixin
from django.core.cache import cache
from django.conf import settings
from .models import RequestLog, BlockedIP

logger = logging.getLogger(__name__)

class IPLoggingMiddleware(MiddlewareMixin):
    """
    Middleware to log IP address, geolocation, and block blacklisted IPs
    """
    
    def get_client_ip(self, request):
        """Extract client IP from request"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip_address = x_forwarded_for.split(',')[0].strip()
        else:
            ip_address = request.META.get('REMOTE_ADDR')
        return ip_address
    
    def get_geolocation(self, ip_address):
        """
        Get geolocation data for an IP address
        Caches results for 24 hours to avoid API rate limits
        """
        cache_key = f'geo_{ip_address}'
        geo_data = cache.get(cache_key)
        
        if geo_data is None:
            try:
                # Using ipinfo.io API (you'll need to set API key in settings)
                api_key = getattr(settings, 'IPINFO_API_KEY', None)
                
                if api_key:
                    response = requests.get(
                        f'https://ipinfo.io/{ip_address}/json',
                        params={'token': api_key},
                        timeout=5
                    )
                else:
                    # Fallback to free API (with rate limits)
                    response = requests.get(
                        f'http://ip-api.com/json/{ip_address}',
                        params={'fields': 'status,country,city,lat,lon,isp'},
                        timeout=5
                    )
                
                if response.status_code == 200:
                    data = response.json()
                    
                    if api_key:
                        # ipinfo.io format
                        geo_data = {
                            'country': data.get('country', ''),
                            'city': data.get('city', ''),
                            'latitude': float(data.get('loc', '0,0').split(',')[0]) if data.get('loc') else None,
                            'longitude': float(data.get('loc', '0,0').split(',')[1]) if data.get('loc') else None,
                            'isp': data.get('org', ''),
                        }
                    else:
                        # ip-api.com format
                        if data.get('status') == 'success':
                            geo_data = {
                                'country': data.get('country', ''),
                                'city': data.get('city', ''),
                                'latitude': data.get('lat'),
                                'longitude': data.get('lon'),
                                'isp': data.get('isp', ''),
                            }
                        else:
                            geo_data = None
                    
                    # Cache for 24 hours if we got valid data
                    if geo_data and geo_data.get('country'):
                        cache.set(cache_key, geo_data, 86400)  # 24 hours
                        logger.debug(f"Cached geolocation for IP: {ip_address}")
                else:
                    logger.warning(f"Geolocation API returned status {response.status_code}")
                    geo_data = None
                    
            except requests.RequestException as e:
                logger.error(f"Geolocation API error: {str(e)}")
                geo_data = None
            except Exception as e:
                logger.error(f"Unexpected error in geolocation: {str(e)}")
                geo_data = None
        
        return geo_data or {}
    
    def is_ip_blocked(self, ip_address):
        """Check if IP is in blacklist (with caching for performance)"""
        cache_key = f'blocked_ip_{ip_address}'
        is_blocked = cache.get(cache_key)
        
        if is_blocked is None:
            # Cache miss - check database
            try:
                blocked_ip = BlockedIP.objects.get(
                    ip_address=ip_address,
                    is_active=True
                )
                # Check if expired
                if blocked_ip.is_expired():
                    blocked_ip.is_active = False
                    blocked_ip.save()
                    is_blocked = False
                else:
                    is_blocked = True
                
                # Cache for 5 minutes
                cache.set(cache_key, is_blocked, 300)
                
            except BlockedIP.DoesNotExist:
                is_blocked = False
                cache.set(cache_key, is_blocked, 300)
        
        return is_blocked
    
    def process_request(self, request):
        """
        Process each request: check blacklist, get geolocation, and log
        """
        ip_address = self.get_client_ip(request)
        
        # Check if IP is blocked
        if self.is_ip_blocked(ip_address):
            logger.warning(f"Blocked request from blacklisted IP: {ip_address}")
            return HttpResponseForbidden("Your IP has been blocked.")
        
        # Get geolocation data
        geo_data = self.get_geolocation(ip_address)
        
        # Log the request with geolocation
        try:
            RequestLog.objects.create(
                ip_address=ip_address,
                path=request.path,
                method=request.method,
                user_agent=request.META.get('HTTP_USER_AGENT', ''),
                country=geo_data.get('country', ''),
                city=geo_data.get('city', ''),
                latitude=geo_data.get('latitude'),
                longitude=geo_data.get('longitude'),
                isp=geo_data.get('isp', '')
            )
            logger.debug(f"Logged request from IP: {ip_address} ({geo_data.get('city', 'Unknown')}, {geo_data.get('country', 'Unknown')})")
        except Exception as e:
            logger.error(f"Failed to log request: {str(e)}")
        
        return None
    
    def process_response(self, request, response):
        """Add tracking info to response"""
        return response
