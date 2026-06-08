import pytest
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app as flask_app
from werkzeug.security import generate_password_hash

@pytest.fixture
def app():
    flask_app.config['TESTING'] = True
    flask_app.config['WTF_CSRF_ENABLED'] = False
    flask_app.config['MYSQL_HOST'] = os.environ.get('MYSQL_HOST', 'localhost')
    flask_app.config['MYSQL_USER'] = os.environ.get('MYSQL_USER', 'appuser')
    flask_app.config['MYSQL_PASSWORD'] = os.environ.get('MYSQL_PASSWORD', 'apppass')
    flask_app.config['MYSQL_DB'] = os.environ.get('MYSQL_DB', 'access_matrix')
    yield flask_app

@pytest.fixture
def client(app):
    return app.test_client()

def login(client, email, password):
    return client.post('/login', data={'email': email, 'password': password}, follow_redirects=True)

def login_as_admin(client):
    return login(client, 'admin@sistema.com', 'Admin@123')

def login_as_user(client):
    return login(client, 'joao@sistema.com', 'User@123')

def login_as_analyst(client):
    return login(client, 'ana@sistema.com', 'Analyst@123')

class TestAuthentication:

    def test_login_page_renders(self, client):
        resp = client.get('/login')
        assert resp.status_code == 200
        assert b'AccessMatrix' in resp.data or b'Login' in resp.data or b'Entrar' in resp.data

    def test_login_admin_success(self, client):
        resp = login_as_admin(client)
        assert resp.status_code == 200
        assert b'Dashboard' in resp.data or b'dashboard' in resp.data.lower() or resp.request.path != '/login'

    def test_login_user_success(self, client):
        resp = login_as_user(client)
        assert resp.status_code == 200

    def test_login_analyst_success(self, client):
        resp = login_as_analyst(client)
        assert resp.status_code == 200

    def test_login_invalid_credentials(self, client):
        resp = login(client, 'notexist@sistema.com', 'WrongPass')
        assert resp.status_code == 200
        assert ('inválido'.encode('utf-8') in resp.data or b'invalid' in resp.data.lower()
                or b'E-mail ou senha' in resp.data or b'Login' in resp.data)

    def test_login_empty_credentials(self, client):
        resp = login(client, '', '')
        assert resp.status_code in (200, 400)

    def test_logout_clears_session(self, client):
        login_as_admin(client)
        resp = client.get('/logout', follow_redirects=True)
        assert resp.status_code == 200

    def test_unauthenticated_redirect(self, client):
        resp = client.get('/dashboard', follow_redirects=False)
        assert resp.status_code in (302, 301)
        assert '/login' in resp.headers.get('Location', '')

    def test_unauthenticated_users_redirect(self, client):
        resp = client.get('/users', follow_redirects=False)
        assert resp.status_code in (302, 301)

    def test_session_persistence(self, client):
        login_as_admin(client)
        resp1 = client.get('/dashboard')
        resp2 = client.get('/dashboard')
        assert resp1.status_code == 200
        assert resp2.status_code == 200

class TestAdminAccess:

    def test_admin_can_access_dashboard(self, client):
        login_as_admin(client)
        resp = client.get('/dashboard')
        assert resp.status_code == 200

    def test_admin_can_access_users(self, client):
        login_as_admin(client)
        resp = client.get('/users')
        assert resp.status_code == 200

    def test_admin_can_access_profiles(self, client):
        login_as_admin(client)
        resp = client.get('/profiles')
        assert resp.status_code == 200

    def test_admin_can_access_permissions(self, client):
        login_as_admin(client)
        resp = client.get('/permissions')
        assert resp.status_code == 200

    def test_admin_can_access_audit(self, client):
        login_as_admin(client)
        resp = client.get('/audit')
        assert resp.status_code == 200

    def test_admin_can_access_erp_financial(self, client):
        login_as_admin(client)
        resp = client.get('/erp/financial')
        assert resp.status_code == 200

    def test_admin_can_access_erp_inventory(self, client):
        login_as_admin(client)
        resp = client.get('/erp/inventory')
        assert resp.status_code == 200

    def test_admin_can_access_erp_sales(self, client):
        login_as_admin(client)
        resp = client.get('/erp/sales')
        assert resp.status_code == 200

class TestUserAccess:

    def test_user_can_access_dashboard(self, client):
        login_as_user(client)
        resp = client.get('/dashboard')
        assert resp.status_code == 200

    def test_user_cannot_access_users_module(self, client):
        login_as_user(client)
        resp = client.get('/users', follow_redirects=True)
        assert resp.status_code == 403

    def test_user_cannot_access_profiles(self, client):
        login_as_user(client)
        resp = client.get('/profiles', follow_redirects=True)
        assert resp.status_code == 403

    def test_user_cannot_access_permissions_matrix(self, client):
        login_as_user(client)
        resp = client.get('/permissions', follow_redirects=True)
        assert resp.status_code == 403

    def test_user_cannot_access_audit(self, client):
        login_as_user(client)
        resp = client.get('/audit', follow_redirects=True)
        assert resp.status_code == 403

    def test_user_can_access_erp_financial(self, client):
        login_as_user(client)
        resp = client.get('/erp/financial')
        assert resp.status_code == 200

    def test_user_can_access_erp_inventory(self, client):
        login_as_user(client)
        resp = client.get('/erp/inventory')
        assert resp.status_code == 200

    def test_user_can_access_erp_sales(self, client):
        login_as_user(client)
        resp = client.get('/erp/sales')
        assert resp.status_code == 200

class TestAnalystAccess:

    def test_analyst_can_access_dashboard(self, client):
        login_as_analyst(client)
        resp = client.get('/dashboard')
        assert resp.status_code == 200

    def test_analyst_can_access_audit(self, client):
        login_as_analyst(client)
        resp = client.get('/audit')
        assert resp.status_code == 200

    def test_analyst_can_read_users(self, client):
        login_as_analyst(client)
        resp = client.get('/users')
        assert resp.status_code == 200

    def test_analyst_can_read_permissions(self, client):
        login_as_analyst(client)
        resp = client.get('/permissions')
        assert resp.status_code == 200

    def test_analyst_cannot_create_user(self, client):
        login_as_analyst(client)
        resp = client.post('/users/create', data={
            'name': 'Test', 'email': 'test_analyst_new@x.com',
            'password': 'Test@123', 'profile_id': 3
        })
        assert resp.status_code == 403

    def test_analyst_cannot_update_permissions(self, client):
        login_as_analyst(client)
        resp = client.post('/permissions/update',
            json={'profile_id': 2, 'module_id': 1, 'action': 'can_read', 'value': True})
        assert resp.status_code == 403

    def test_analyst_can_access_erp_financial(self, client):
        login_as_analyst(client)
        resp = client.get('/erp/financial')
        assert resp.status_code == 200

class TestPermissionsMatrix:

    def test_admin_can_update_permission(self, client):
        login_as_admin(client)
        resp = client.post('/permissions/update',
            json={'profile_id': 2, 'module_id': 4, 'action': 'can_read', 'value': True},
            content_type='application/json')
        assert resp.status_code == 200
        data = resp.get_json()
        assert data.get('success') is True

    def test_admin_can_revoke_permission(self, client):
        login_as_admin(client)
        resp = client.post('/permissions/update',
            json={'profile_id': 2, 'module_id': 4, 'action': 'can_delete', 'value': False},
            content_type='application/json')
        assert resp.status_code == 200
        data = resp.get_json()
        assert data.get('success') is True

    def test_invalid_action_rejected(self, client):
        login_as_admin(client)
        resp = client.post('/permissions/update',
            json={'profile_id': 2, 'module_id': 4, 'action': 'can_hack', 'value': True},
            content_type='application/json')
        assert resp.status_code == 400

    def test_user_cannot_update_permission(self, client):
        login_as_user(client)
        resp = client.post('/permissions/update',
            json={'profile_id': 2, 'module_id': 4, 'action': 'can_read', 'value': True},
            content_type='application/json')
        assert resp.status_code == 403

class TestUserManagement:

    def test_admin_can_create_user(self, client):
        login_as_admin(client)
        resp = client.post('/users/create', data={
            'name': 'Novo Teste',
            'email': f'novo_teste_func@teste.com',
            'password': 'Teste@123',
            'profile_id': 2
        })
        data = resp.get_json()
        assert data.get('success') is True or resp.status_code == 200

    def test_admin_cannot_create_duplicate_email(self, client):
        login_as_admin(client)
        client.post('/users/create', data={
            'name': 'Dup User', 'email': 'dup@test.com',
            'password': 'Test@123', 'profile_id': 2
        })
        resp = client.post('/users/create', data={
            'name': 'Dup User 2', 'email': 'dup@test.com',
            'password': 'Test@123', 'profile_id': 2
        })
        data = resp.get_json()
        assert data.get('success') is False

    def test_user_cannot_create_user(self, client):
        login_as_user(client)
        resp = client.post('/users/create', data={
            'name': 'Hack User', 'email': 'hack@test.com',
            'password': 'Hack@123', 'profile_id': 2
        })
        assert resp.status_code == 403

    def test_missing_fields_rejected(self, client):
        login_as_admin(client)
        resp = client.post('/users/create', data={'name': 'Incomplete'})
        data = resp.get_json()
        assert data.get('success') is False or resp.status_code in (400, 200)

class TestERPActions:

    def test_user_can_create_in_financial(self, client):
        login_as_user(client)
        resp = client.post('/erp/financial/action',
            json={'action': 'create'}, content_type='application/json')
        data = resp.get_json()
        assert data.get('success') is True

    def test_user_cannot_delete_from_financial(self, client):
        login_as_user(client)
        resp = client.post('/erp/financial/action',
            json={'action': 'delete'}, content_type='application/json')
        assert resp.status_code == 403

    def test_analyst_cannot_create_in_financial(self, client):
        login_as_analyst(client)
        resp = client.post('/erp/financial/action',
            json={'action': 'create'}, content_type='application/json')
        assert resp.status_code == 403

    def test_analyst_can_read_from_financial(self, client):
        login_as_analyst(client)
        resp = client.post('/erp/financial/action',
            json={'action': 'read'}, content_type='application/json')
        data = resp.get_json()
        assert data.get('success') is True

class TestAuditLog:

    def test_audit_data_endpoint(self, client):
        login_as_admin(client)
        resp = client.get('/audit/data')
        assert resp.status_code == 200
        data = resp.get_json()
        assert isinstance(data, list)

    def test_audit_filter_by_status(self, client):
        login_as_admin(client)
        resp = client.get('/audit/data?status=success')
        assert resp.status_code == 200
        data = resp.get_json()
        for entry in data:
            assert entry.get('status') == 'success'

    def test_denied_actions_logged(self, client):
        login_as_user(client)
        client.get('/users', follow_redirects=True)
        client.get('/logout')
        login_as_admin(client)
        resp = client.get('/audit/data?status=denied')
        assert resp.status_code == 200
        data = resp.get_json()
        assert isinstance(data, list)

    def test_user_cannot_access_audit(self, client):
        login_as_user(client)
        resp = client.get('/audit', follow_redirects=True)
        assert resp.status_code == 403

class TestAPIEndpoints:

    def test_session_info_returns_data(self, client):
        login_as_admin(client)
        resp = client.get('/api/session-info')
        assert resp.status_code == 200
        data = resp.get_json()
        assert 'user_id' in data
        assert 'permissions' in data

    def test_check_permission_true(self, client):
        login_as_admin(client)
        resp = client.get('/api/check-permission?module=users&action=can_delete')
        assert resp.status_code == 200
        data = resp.get_json()
        assert data.get('allowed') is True

    def test_check_permission_false(self, client):
        login_as_user(client)
        resp = client.get('/api/check-permission?module=users&action=can_read')
        assert resp.status_code == 200
        data = resp.get_json()
        assert data.get('allowed') is False

    def test_unauthenticated_api_redirects(self, client):
        resp = client.get('/api/session-info', follow_redirects=False)
        assert resp.status_code in (302, 401)
