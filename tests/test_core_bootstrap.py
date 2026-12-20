import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from src.nexora.app import create_app
from src.nexora.config import Settings, PROFILES, ROOT
from src.nexora.db import health, migrate
from src.nexora.modules import catalogue

class CoreBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(create_app(Settings()))

    def test_health(self):
        r = self.client.get('/api/v1/health')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()['database']['status'], 'not_configured')
        self.assertEqual(r.json()['auth'], 'not_implemented')
        self.assertEqual(r.headers['cache-control'], 'no-store')

    def test_unconfigured_not_ready(self):
        self.assertEqual(self.client.get('/api/v1/readiness').status_code, 503)

    def test_ready_requires_database(self):
        with patch('src.nexora.app.health', return_value={'status':'ready','schema_version':1}):
            self.assertEqual(self.client.get('/api/v1/readiness').status_code, 200)

    def test_profiles_installed_but_not_operational(self):
        for profile in PROFILES:
            modules = catalogue(profile)
            self.assertEqual(sum(m['installed'] for m in modules), 5)
            self.assertEqual(sum(m['selected'] for m in modules),
                             5 if profile == 'integrated' else 1 if profile == 'core' else 2)

    def test_modules_and_detail(self):
        self.assertEqual(len(self.client.get('/api/v1/modules').json()['modules']), 5)
        self.assertTrue(self.client.get('/api/v1/modules/soc').json()['installed'])
        self.assertFalse(self.client.get('/api/v1/modules/soc').json()['enabled'])
        self.assertEqual(self.client.get('/api/v1/modules/unknown').status_code,404)

    def test_asset_and_service(self):
        demo = self.client.get('/api/v1/demo').json()
        self.assertEqual(demo['environment'], 'synthetic')
        self.assertEqual(len(demo['records']), 5)
        for record in demo['records']:
            d = self.client.get('/api/v1/demo/'+record['id']).json()
            self.assertEqual(d['record']['id'], record['id'])
            self.assertEqual(d['source']['id'], record['source_id'])
        self.assertEqual(self.client.get('/api/v1/demo/unknown').status_code,404)

    def test_db_failure_redacted(self):
        with patch('src.nexora.db.connect', side_effect=RuntimeError('sensitive password')):
            data = health(Settings(db_enabled=True,db_password='sensitive password'))
        self.assertEqual(data, {'status':'unavailable', 'schema_version':None})

    def test_disabled_migration_rejected(self):
        with self.assertRaises(ValueError):
            migrate(Settings())

    @unittest.skipUnless((ROOT/'frontend/dist/index.html').exists(), 'frontend build missing')
    def test_built_pages(self):
        for path in ('/', '/admin'):
            r=self.client.get(path)
            self.assertEqual(r.status_code,200)
            self.assertIn('lang="fa" dir="rtl"', r.text)
        self.assertEqual(self.client.get('/no-such-route').status_code,404)

if __name__ == '__main__':
    unittest.main()
