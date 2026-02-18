# ip_tracking/views.py
from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.conf import settings
from django_ratelimit.decorators import ratelimit
import logging

logger = logging.getLogger(__name__)

@ratelimit(key='ip', rate='5/m', method='POST', block=True)
def login_view(request):
    """
    Login view with rate limiting:
    - 5 requests per minute for anonymous users
    - 10 requests per minute for authenticated users (handled in settings)
    """
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')
        
        user = authenticate(request, username=username, password=password)
        
        if user is not None:
            login(request, user)
            logger.info(f"Successful login for user: {username} from IP: {request.META.get('REMOTE_ADDR')}")
            messages.success(request, 'Login successful!')
            return redirect('dashboard')
        else:
            logger.warning(f"Failed login attempt for user: {username} from IP: {request.META.get('REMOTE_ADDR')}")
            messages.error(request, 'Invalid username or password.')
    
    return render(request, 'ip_tracking/login.html')

@login_required
def logout_view(request):
    """Logout view"""
    logout(request)
    messages.info(request, 'You have been logged out.')
    return redirect('login')

@login_required
@ratelimit(key='ip', rate='10/m', method='GET', block=True)
def dashboard(request):
    """
    Dashboard view with rate limiting for authenticated users
    """
    return render(request, 'ip_tracking/dashboard.html')

@ratelimit(key='ip', rate='3/h', method='POST', block=True)
def password_reset_request(request):
    """
    Password reset request with strict rate limiting (3 per hour)
    """
    if request.method == 'POST':
        email = request.POST.get('email')
        # Password reset logic here
        messages.success(request, 'If the email exists, a reset link has been sent.')
        return redirect('login')
    
    return render(request, 'ip_tracking/password_reset.html')
