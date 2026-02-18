# ip_tracking/tasks.py
from celery import shared_task
from django.utils import timezone
from django.db.models import Count, Q
from datetime import timedelta
import logging
from .models import RequestLog, SuspiciousIP, BlockedIP

logger = logging.getLogger(__name__)

@shared_task
def detect_suspicious_ips():
    """
    Celery task to detect suspicious IPs based on:
    - High request volume (>100 requests/hour)
    - Access to sensitive paths (/admin, /login, etc.)
    - Failed login attempts
    - Unusual patterns
    """
    logger.info("Starting suspicious IP detection task")
    
    # Time window for analysis (last hour)
    end_time = timezone.now()
    start_time = end_time - timedelta(hours=1)
    
    # Sensitive paths to monitor
    sensitive_paths = [
        '/admin',
        '/login',
        '/password-reset',
        '/api/admin',
        '/manage',
        '/wp-admin',  # Common attack target
        '/.env',      # Common config file exposure
        '/.git',      # Source code exposure
    ]
    
    # 1. Detect IPs with high request volume
    high_volume_ips = RequestLog.objects.filter(
        timestamp__gte=start_time,
        timestamp__lte=end_time
    ).values('ip_address').annotate(
        request_count=Count('id')
    ).filter(request_count__gt=100)
    
    for item in high_volume_ips:
        ip = item['ip_address']
        count = item['request_count']
        
        # Determine severity based on request count
        if count > 500:
            severity = 'CRITICAL'
        elif count > 300:
            severity = 'HIGH'
        elif count > 200:
            severity = 'MEDIUM'
        else:
            severity = 'LOW'
        
        suspicious_ip, created = SuspiciousIP.objects.update_or_create(
            ip_address=ip,
            defaults={
                'reason': f'High request volume: {count} requests in the last hour',
                'severity': severity,
                'request_count': count,
                'detected_by': 'rate',
                'last_seen': end_time
            }
        )
        
        if created:
            logger.warning(f"New suspicious IP detected (high volume): {ip} - {count} requests")
            
            # Auto-block critical threats
            if severity in ['HIGH', 'CRITICAL']:
                suspicious_ip.auto_block()
                logger.info(f"Auto-blocked IP: {ip}")
    
    # 2. Detect IPs accessing sensitive paths
    for path in sensitive_paths:
        sensitive_access = RequestLog.objects.filter(
            timestamp__gte=start_time,
            path__icontains=path
        ).values('ip_address').annotate(
            access_count=Count('id')
        ).filter(access_count__gt=0)
        
        for item in sensitive_access:
            ip = item['ip_address']
            count = item['access_count']
            
            # Check if already flagged
            existing = SuspiciousIP.objects.filter(
                ip_address=ip,
                detected_by__in=['path', 'rate']
            ).first()
            
            if existing:
                # Update existing record
                existing.reason += f"; Accessed sensitive path '{path}' {count} times"
                existing.severity = 'HIGH' if existing.severity != 'CRITICAL' else existing.severity
                existing.detected_by = 'path'
                existing.save()
            else:
                # Create new record
                suspicious_ip = SuspiciousIP.objects.create(
                    ip_address=ip,
                    reason=f"Accessed sensitive path '{path}' {count} times",
                    severity='HIGH',
                    request_count=count,
                    detected_by='path'
                )
                logger.warning(f"New suspicious IP detected (path access): {ip} - accessed {path}")
    
    # 3. Detect failed login attempts (requires authentication logs)
    # This would need a separate LoginAttempt model
    # For now, we'll detect login page access with high frequency
    login_attempts = RequestLog.objects.filter(
        timestamp__gte=start_time,
        path__icontains='login'
    ).values('ip_address').annotate(
        attempt_count=Count('id')
    ).filter(attempt_count__gt=10)  # More than 10 login attempts per hour
    
    for item in login_attempts:
        ip = item['ip_address']
        count = item['attempt_count']
        
        suspicious_ip, created = SuspiciousIP.objects.update_or_create(
            ip_address=ip,
            defaults={
                'reason': f'Excessive login attempts: {count} in the last hour',
                'severity': 'HIGH' if count > 30 else 'MEDIUM',
                'request_count': count,
                'detected_by': 'login',
                'last_seen': end_time
            }
        )
        
        if created:
            logger.warning(f"New suspicious IP detected (login attempts): {ip} - {count} attempts")
    
    # 4. Detect unusual patterns (e.g., sequential scanning)
    # This is a simplified version - in production, you'd use ML models
    scanners = RequestLog.objects.filter(
        timestamp__gte=start_time
    ).values('ip_address').annotate(
        unique_paths=Count('path', distinct=True)
    ).filter(unique_paths__gt=50)  # Accessing many different paths
    
    for item in scanners:
        ip = item['ip_address']
        unique_paths = item['unique_paths']
        
        # Check if not already flagged for other reasons
        if not SuspiciousIP.objects.filter(ip_address=ip).exists():
            suspicious_ip = SuspiciousIP.objects.create(
                ip_address=ip,
                reason=f'Possible scanning behavior: accessed {unique_paths} unique paths',
                severity='MEDIUM',
                request_count=unique_paths,
                detected_by='pattern'
            )
            logger.warning(f"New suspicious IP detected (scanning): {ip} - {unique_paths} unique paths")
    
    logger.info("Suspicious IP detection task completed")
    return f"Processed {high_volume_ips.count()} high-volume IPs"

@shared_task
def cleanup_old_suspicious_ips():
    """
    Clean up old suspicious IP records after 30 days
    """
    cutoff_date = timezone.now() - timedelta(days=30)
    deleted_count = SuspiciousIP.objects.filter(
        last_seen__lt=cutoff_date,
        status__in=['RESOLVED', 'FALSE_POSITIVE']
    ).delete()
    
    logger.info(f"Cleaned up {deleted_count[0]} old suspicious IP records")
    return f"Cleaned up {deleted_count[0]} records"

@shared_task
def generate_anomaly_report():
    """
    Generate a report of top suspicious IPs
    """
    report = {
        'generated_at': timezone.now().isoformat(),
        'total_suspicious': SuspiciousIP.objects.count(),
        'by_severity': {},
        'by_status': {},
        'top_offenders': []
    }
    
    # Count by severity
    for severity, _ in SuspiciousIP.SEVERITY_CHOICES:
        report['by_severity'][severity] = SuspiciousIP.objects.filter(severity=severity).count()
    
    # Count by status
    for status, _ in SuspiciousIP.STATUS_CHOICES:
        report['by_status'][status] = SuspiciousIP.objects.filter(status=status).count()
    
    # Top 10 most active suspicious IPs
    top_ips = SuspiciousIP.objects.filter(
        status__in=['NEW', 'INVESTIGATING', 'CONFIRMED']
    ).order_by('-request_count')[:10]
    
    for ip in top_ips:
        report['top_offenders'].append({
            'ip': str(ip.ip_address),
            'severity': ip.severity,
            'reason': ip.reason,
            'request_count': ip.request_count,
            'first_seen': ip.first_seen.isoformat(),
            'last_seen': ip.last_seen.isoformat()
        })
    
    logger.info(f"Generated anomaly report: {report['total_suspicious']} suspicious IPs")
    return report
