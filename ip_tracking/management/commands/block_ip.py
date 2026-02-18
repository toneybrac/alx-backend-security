
from django.core.management.base import BaseCommand
from ip_tracking.models import BlockedIP
import argparse

class Command(BaseCommand):
    help = 'Add IP addresses to the blocked list'
    
    def add_arguments(self, parser):
        parser.add_argument('ip_address', nargs='+', type=str, help='IP address to block')
        parser.add_argument('--reason', type=str, help='Reason for blocking')
    
    def handle(self, *args, **options):
        ip_addresses = options['ip_address']
        reason = options.get('reason', 'Manual block')
        
        for ip_address in ip_addresses:
            try:
                # Check if IP is already blocked
                blocked_ip, created = BlockedIP.objects.get_or_create(
                    ip_address=ip_address,
                    defaults={'reason': reason}
                )
                
                if created:
                    self.stdout.write(
                        self.style.SUCCESS(f'Successfully blocked IP: {ip_address}')
                    )
                else:
                    self.stdout.write(
                        self.style.WARNING(f'IP {ip_address} is already blocked')
                    )
                    
            except Exception as e:
                self.stderr.write(
                    self.style.ERROR(f'Error blocking IP {ip_address}: {str(e)}')
                )
