import json
import logging
import os
import secrets
import time
import re
import threading
from urllib.parse import urlsplit
from flask import request, session, jsonify


class JsonFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps({'time': self.formatTime(record), 'level': record.levelname,
                           'message': record.getMessage()})


def configure(app):
    production = os.getenv('TRIVOX_ENV') == 'production'
    secret = os.getenv('TRIVOX_SECRET_KEY')
    if production and (not secret or len(secret) < 32):
        raise RuntimeError('Production requires TRIVOX_SECRET_KEY with at least 32 characters')
    app.config.update(SECRET_KEY=secret or secrets.token_hex(32),
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
                      SESSION_COOKIE_SECURE=production, SESSION_REFRESH_EACH_REQUEST=False)
    if production:
        origin = os.getenv('TRIVOX_PANEL_ORIGIN', '')
        if not re.fullmatch(r'https://(?:[a-z0-9-]+\.)+[a-z0-9-]+', origin):
            raise RuntimeError('Set HTTPS panel origin to a bare DNS hostname without a trailing slash')
        if secret.startswith(('REPLACE_', 'GENERATE_')):
            raise RuntimeError('Generate a private panel secret first')
        if os.getenv('TRIVOX_MANAGED_TUNNEL') != '1':
            raise RuntimeError('Production uses the dedicated cloudflared service')
        if os.getenv('TRIVOX_SITE_MODE') != 'paths' or os.getenv('TRIVOX_SITES_DOMAIN'):
            raise RuntimeError('This release requires TRIVOX_SITE_MODE=paths and an empty TRIVOX_SITES_DOMAIN')
        if os.getenv('TRIVOX_EXECUTION_MODE') != 'docker':
            raise RuntimeError('Production requires Docker execution mode')
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    app.logger.handlers = [handler]
    app.logger.setLevel(logging.INFO)
    attempts = {}
    attempts_lock = threading.Lock()

    def csrf_token():
        if 'csrf_token' not in session:
            session['csrf_token'] = secrets.token_urlsafe(32)
        return session['csrf_token']
    app.jinja_env.globals['csrf_token'] = csrf_token

    @app.before_request
    def protect_mutations():
        # Only the two public site handlers are outside panel authentication.
        if request.endpoint in ('proxy_user_site', 'proxy_user_site_redirect'):
            return
        if production and request.method not in ('GET', 'HEAD', 'OPTIONS'):
            if request.headers.get('Origin') not in (None, origin):
                return jsonify(error='Invalid panel origin'), 403
        if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
            supplied = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token', '')
            expected = session.get('csrf_token', '')
            if not expected or not secrets.compare_digest(str(supplied), expected):
                return jsonify(success=False, error='Invalid CSRF token. Reload the page.'), 403
        if request.endpoint == 'login' and request.method == 'POST':
            now = time.monotonic()
            key = request.remote_addr
            with attempts_lock:
                for stale in [k for k, v in attempts.items() if now - v[0] > 60]:
                    attempts.pop(stale, None)
                count = attempts.get(key, (now, 0))
                if count[1] >= 10 or (key not in attempts and len(attempts) >= 10000):
                    return jsonify(error='Too many login attempts. Try again in one minute.'), 429
                attempts[key] = (count[0], count[1] + 1)
    @app.after_request
    def security_headers(response):
        response.headers.setdefault('X-Content-Type-Options', 'nosniff')
        response.headers.setdefault('Referrer-Policy', 'same-origin')
        if response.mimetype == 'text/html' and request.endpoint not in ('proxy_user_site', 'proxy_user_site_redirect'):
            response.headers['Cache-Control'] = 'private, no-store, no-transform'
        response.headers.setdefault('X-Frame-Options', 'DENY')
        if production:
            if request.endpoint not in ('proxy_user_site', 'proxy_user_site_redirect'):
                response.headers.setdefault('Cross-Origin-Resource-Policy', 'same-origin')
                response.headers.setdefault('Cross-Origin-Opener-Policy', 'same-origin')
            response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
        if request.method != 'GET':
            app.logger.info('request method=%s endpoint=%s status=%s', request.method,
                            request.endpoint, response.status_code)
        return response
