from django.db import models
from django.utils import timezone
from datetime import timedelta

class RequestLog(models.Model):
    """
    Model to store request log data including IP address, timestamp, and path.
    """
    ip_address = models.GenericIPAddressField()
    timestamp = models.DateTimeField(auto_now_add=True)
    path = models.CharField(max_length=255)
    user_agent = models.TextField(blank=True, null=True)
    method = models.CharField(max_length=10, blank=True, null=True)
    country = models.CharField(max_length=100, blank=True, null=True)
    city = models.CharField(max_length=100, blank=True, null=True)
    
    class Meta:
        ordering = ['-timestamp']
        verbose_name = 'Request Log'
        verbose_name_plural = 'Request Logs'
        indexes = [
            models.Index(fields=['-timestamp']),
            models.Index(fields=['ip_address']),
            models.Index(fields=['path']),
            models.Index(fields=['country']),
        ]
    
    def __str__(self):
        return f"{self.ip_address} - {self.path} - {self.timestamp}"
    
    @classmethod
    def get_recent_requests(cls, ip_address, hours=1):
        """Get recent requests for an IP address"""
        time_threshold = timezone.now() - timedelta(hours=hours)
        return cls.objects.filter(
            ip_address=ip_address,
            timestamp__gte=time_threshold
        )


class BlockedIP(models.Model):
    """
    Model to store blocked IP addresses.
    """
    ip_address = models.GenericIPAddressField(unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    reason = models.TextField(blank=True, null=True)
    
    class Meta:
        ordering = ['-created_at']
        verbose_name = 'Blocked IP'
        verbose_name_plural = 'Blocked IPs'
        indexes = [
            models.Index(fields=['ip_address']),
        ]
    
    def __str__(self):
        return f"{self.ip_address} - {self.created_at}"


class SuspiciousIP(models.Model):
    """
    Model to store suspicious IP addresses detected by anomaly detection.
    """
    REASON_CHOICES = [
        ('high_request_rate', 'High Request Rate'),
        ('sensitive_path_access', 'Sensitive Path Access'),
        ('multiple_suspicious_activities', 'Multiple Suspicious Activities'),
    ]
    
    ip_address = models.GenericIPAddressField()
    detected_at = models.DateTimeField(auto_now_add=True)
    reason = models.CharField(max_length=50, choices=REASON_CHOICES)
    description = models.TextField(blank=True, null=True)
    is_blocked = models.BooleanField(default=False)
    
    class Meta:
        ordering = ['-detected_at']
        verbose_name = 'Suspicious IP'
        verbose_name_plural = 'Suspicious IPs'
        indexes = [
            models.Index(fields=['ip_address']),
            models.Index(fields=['detected_at']),
            models.Index(fields=['is_blocked']),
        ]
        unique_together = ['ip_address', 'reason']
    
    def __str__(self):
        return f"{self.ip_address} - {self.get_reason_display()} - {self.detected_at}"
