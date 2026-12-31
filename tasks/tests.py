from django.contrib.auth.models import User
from django.test import Client, TestCase, override_settings


class CookieJWTTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username='cookie-user',
            password='test-password-123',
        )
        self.client = Client(enforce_csrf_checks=True)
        self.client.get('/api/csrf/')
        self.csrf_token = self.client.cookies['csrftoken'].value
        self.csrf_headers = {'HTTP_X_CSRFTOKEN': self.csrf_token}

    def test_login_refresh_and_logout_use_http_only_cookies(self):
        login_response = self.client.post(
            '/api/login/',
            {'username': 'cookie-user', 'password': 'test-password-123'},
            content_type='application/json',
            **self.csrf_headers,
        )

        self.assertEqual(login_response.status_code, 200)
        self.assertNotIn('access', login_response.json())
        self.assertTrue(login_response.cookies['access']['httponly'])
        self.assertTrue(login_response.cookies['refresh']['httponly'])

        tasks_response = self.client.get('/api/tasks/')
        self.assertEqual(tasks_response.status_code, 200)

        refresh_response = self.client.post(
            '/api/token/refresh/',
            content_type='application/json',
            **self.csrf_headers,
        )
        self.assertEqual(refresh_response.status_code, 200)
        self.assertTrue(refresh_response.cookies['access']['httponly'])

        logout_response = self.client.post(
            '/api/logout/',
            content_type='application/json',
            **self.csrf_headers,
        )
        self.assertEqual(logout_response.status_code, 200)
        self.assertEqual(logout_response.cookies['access']['max-age'], 0)
        self.assertEqual(logout_response.cookies['refresh']['max-age'], 0)

    def test_login_requires_csrf_token(self):
        response = self.client.post(
            '/api/login/',
            {'username': 'cookie-user', 'password': 'test-password-123'},
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 403)

    @override_settings(
        DEBUG=False,
        COOKIE_SAMESITE='Lax',
        CSRF_TRUSTED_ORIGINS=[
            'https://task-management-django-frontend.vercel.app',
        ],
    )
    def test_production_auth_cookies_are_secure_and_dashboard_is_authenticated(self):
        login_response = self.client.post(
            '/api/login/',
            {'username': 'cookie-user', 'password': 'test-password-123'},
            content_type='application/json',
            secure=True,
            HTTP_ORIGIN='https://task-management-django-frontend.vercel.app',
            **self.csrf_headers,
        )

        self.assertEqual(login_response.status_code, 200)
        for name in ('access', 'refresh'):
            self.assertTrue(login_response.cookies[name]['secure'])
            self.assertEqual(login_response.cookies[name]['samesite'], 'Lax')

        tasks_response = self.client.get('/api/tasks/', secure=True)
        self.assertEqual(tasks_response.status_code, 200)

    @override_settings(DEBUG=True)
    def test_auth_cookies_work_over_http_in_debug_mode(self):
        login_response = self.client.post(
            '/api/login/',
            {'username': 'cookie-user', 'password': 'test-password-123'},
            content_type='application/json',
            **self.csrf_headers,
        )

        self.assertEqual(login_response.status_code, 200)
        for name in ('access', 'refresh'):
            self.assertFalse(login_response.cookies[name]['secure'])
            self.assertEqual(login_response.cookies[name]['samesite'], 'Lax')

        tasks_response = self.client.get('/api/tasks/')
        self.assertEqual(tasks_response.status_code, 200)

        logout_response = self.client.post(
            '/api/logout/',
            content_type='application/json',
            **self.csrf_headers,
        )
        for name in ('access', 'refresh'):
            self.assertFalse(logout_response.cookies[name]['secure'])
            self.assertEqual(logout_response.cookies[name]['samesite'], 'Lax')

    def test_health_check_requires_database_and_returns_ok(self):
        response = self.client.get('/api/health/')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {'status': 'ok'})

    def test_registration_applies_configured_password_validators(self):
        response = self.client.post(
            '/api/register/',
            {
                'username': 'weak-password-user',
                'email': 'weak@example.com',
                'password': 'password123',
            },
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn('password', response.json())
