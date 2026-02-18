# ip_tracking/models.py (update RequestLog model)
from django.db import models
from django.utils import timezone

class RequestLog(models.Model):
    """
    Model to log incoming requests with IP address, timestamp, path, and geolocation
    """
    ip_address = models.GenericIPAddressField(
        help_text="IP address of the client"
    )
    timestamp = models.DateTimeField(
        default=timezone.now,
        db_index=True,
        help_text="Timestamp of the request"
    )
    path = models.CharField(
        max_length=255,
        help_text="Request path"
    )
    method = models.CharField(
        max_length=10,
        default='GET',
        help_text="HTTP method"
    )
    user_agent = models.TextField(
        blank=True,
        null=True,
        help_text="User agent string"
    )
    
    # Geolocation fields
    country = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="Country from IP geolocation"
    )
    city = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="City from IP geolocation"
    )
    latitude = models.FloatField(
        blank=True,
        null=True,
        help_text="Latitude from IP geolocation"
    )
    longitude = models.FloatField(
        blank=True,
        null=True,
        help_text="Longitude from IP geolocation"
    )
    isp = models.CharField(
        max_length=200,
        blank=True,
        null=True,
        help_text="ISP information"
    )
    
    class Meta:
        verbose_name = "Request Log"
        verbose_name_plural = "Request Logs"
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['ip_address']),
            models.Index(fields=['timestamp']),
            models.Index(fields=['country']),
            models.Index(fields=['city']),
        ]
    
    def __str__(self):
        location = f"{self.city}, {self.country}" if self.city and self.country else "Unknown location"
        return f"{self.ip_address} ({location}) - {self.path} - {self.timestamp}"


class BlockedIP(models.Model):
    # ... (existing code from Task 1)
    ip_address = models.GenericIPAddressField(unique=True)
    reason = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    is_active = models.BooleanField(default=True)
    
    class Meta:
        verbose_name = "Blocked IP"
        verbose_name_plural = "Blocked IPs"
    
    def __str__(self):
        return f"{self.ip_address} - {'Active' if self.is_active else 'Inactive'}"
    
    def is_expired(self):
        if self.expires_at and self.expires_at < timezone.now():
            return True
        return False




# ip_tracking/models.py (add SuspiciousIP model)

class SuspiciousIP(models.Model):
    """
    Model to store IPs flagged for suspicious activity
    """
    SEVERITY_CHOICES = [
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical'),
    ]
    
    STATUS_CHOICES = [
        ('NEW', 'Newly Detected'),
        ('INVESTIGATING', 'Under Investigation'),
        ('CONFIRMED', 'Confirmed Threat'),
        ('FALSE_POSITIVE', 'False Positive'),
        ('RESOLVED', 'Resolved'),
    ]
    
    ip_address = models.GenericIPAddressField(
        db_index=True,
        help_text="Suspicious IP address"
    )
    reason = models.TextField(
        help_text="Reason for flagging as suspicious"
    )
    severity = models.CharField(
        max_length=10,
        choices=SEVERITY_CHOICES,
        default='MEDIUM',
        help_text="Severity level"
    )
    status = models.CharField(
        max_length=15,
        choices=STATUS_CHOICES,
        default='NEW',
        help_text="Investigation status"
    )
    request_count = models.IntegerField(
        default=0,
        help_text="Number of requests from this IP"
    )
    first_seen = models.DateTimeField(
        auto_now_add=True,
        help_text="When first suspicious activity detected"
    )
    last_seen = models.DateTimeField(
        auto_now=True,
        help_text="When last activity seen"
    )
    detected_by = models.CharField(
        max_length=50,
        help_text="Detection method (rate, path, pattern, etc.)"
    )
    notes = models.TextField(
        blank=True,
        help_text="Additional notes"
    )
    auto_blocked = models.BooleanField(
        default=False,
        help_text="Whether IP was automatically blocked"
    )
    
    class Meta:
        verbose_name = "Suspicious IP"
        verbose_name_plural = "Suspicious IPs"
        ordering = ['-last_seen']
        indexes = [
            models.Index(fields=['ip_address', 'status']),
            models.Index(fields=['severity']),
            models.Index(fields=['first_seen']),
        ]
    
    def __str__(self):
        return f"{self.ip_address} - {self.severity} - {self.reason[:50]}"
    
    def auto_block(self):
        """Automatically block this IP"""
        from .models import BlockedIP
        BlockedIP.objects.get_or_create(
            ip_address=self.ip_address,
            defaults={
                'reason': f'Auto-blocked: {self.reason}',
                'is_active': True
            }
        )
        self.auto_blocked = True
        self.status = 'CONFIRMED'
        self.save()
