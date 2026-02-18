# ip_tracking/management/commands/block_ip.py
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from datetime import timedelta
from ip_tracking.models import BlockedIP
import re

class Command(BaseCommand):
    help = 'Add an IP address to the blacklist'
    
    def add_arguments(self, parser):
        parser.add_argument(
            'ip_address',
            type=str,
            help='IP address to block'
        )
        parser.add_argument(
            '--reason',
            type=str,
            default='',
            help='Reason for blocking'
        )
        parser.add_argument(
            '--duration',
            type=int,
            default=None,
            help='Block duration in hours (default: permanent)'
        )
        parser.add_argument(
            '--unblock',
            action='store_true',
            help='Unblock an IP instead of blocking'
        )
    
    def validate_ip(self, ip_address):
        """Validate IP address format"""
        ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        ipv6_pattern = r'^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$'
        
        if re.match(ipv4_pattern, ip_address):
            # Validate IPv4 octets
            octets = ip_address.split('.')
            for octet in octets:
                if int(octet) > 255:
                    return False
            return True
        elif re.match(ipv6_pattern, ip_address):
            return True
        return False
    
    def handle(self, *args, **options):
        ip_address = options['ip_address']
        reason = options['reason']
        duration = options['duration']
        unblock = options['unblock']
        
        # Validate IP address
        if not self.validate_ip(ip_address):
            raise CommandError(f'Invalid IP address format: {ip_address}')
        
        if unblock:
            # Unblock the IP
            try:
                blocked_ip = BlockedIP.objects.get(ip_address=ip_address)
                blocked_ip.is_active = False
                blocked_ip.save()
                self.stdout.write(
                    self.style.SUCCESS(f'Successfully unblocked IP: {ip_address}')
                )
            except BlockedIP.DoesNotExist:
                self.stdout.write(
                    self.style.WARNING(f'IP {ip_address} was not in blacklist')
                )
        else:
            # Block the IP
            expires_at = None
            if duration:
                expires_at = timezone.now() + timedelta(hours=duration)
            
            blocked_ip, created = BlockedIP.objects.get_or_create(
                ip_address=ip_address,
                defaults={
                    'reason': reason,
                    'expires_at': expires_at,
                    'is_active': True
                }
            )
            
            if not created:
                # Update existing entry
                blocked_ip.reason = reason
                blocked_ip.expires_at = expires_at
                blocked_ip.is_active = True
                blocked_ip.save()
                self.stdout.write(
                    self.style.SUCCESS(f'Updated block for IP: {ip_address}')
                )
            else:
                self.stdout.write(
                    self.style.SUCCESS(f'Successfully blocked IP: {ip_address}')
                )
            
            if duration:
                self.stdout.write(
                    f'Block expires in {duration} hours'
                )
