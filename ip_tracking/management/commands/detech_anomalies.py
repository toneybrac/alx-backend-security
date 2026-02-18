# ip_tracking/management/commands/detect_anomalies.py
from django.core.management.base import BaseCommand
from ip_tracking.tasks import detect_suspicious_ips
import logging

logger = logging.getLogger(__name__)

class Command(BaseCommand):
    help = 'Manually run anomaly detection to flag suspicious IPs'
    
    def add_arguments(self, parser):
        parser.add_argument(
            '--async',
            action='store_true',
            dest='async_mode',
            help='Run asynchronously as a Celery task',
        )
    
    def handle(self, *args, **options):
        async_mode = options.get('async_mode', False)
        
        if async_mode:
            # Run asynchronously
            task = detect_suspicious_ips.delay()
            self.stdout.write(
                self.style.SUCCESS(f'Started anomaly detection task: {task.id}')
            )
        else:
            # Run synchronously
            self.stdout.write('Running anomaly detection synchronously...')
            result = detect_suspicious_ips()
            self.stdout.write(self.style.SUCCESS(f'Result: {result}'))
