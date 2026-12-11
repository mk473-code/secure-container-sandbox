import os, tempfile, base64, hashlib, hmac, struct, time, unittest
from flask import Flask
from phase2 import auth as auth_mod
from phase2.auth_api import phase2_auth_bp
from phase2.requests_api import requests_bp

PASSWORD = "Str0ng!Passphrase123"
ADMIN_PASSWORD = "Adm1n!Passphrase2026"

def totp_code(secret: str, at_time: float) -> str:
    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int(at_time // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset: offset + 4])[0] & 0x7FFFFFFF
    return str(value % 1000000).zfill(6)

class AccessRequestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._root = tempfile.mkdtemp(prefix='p2-req-env-')
        os.environ['SCS_PHASE2_STATE_DIR'] = cls._root
        os.environ['SCS_PHASE2_SECRET_KEY'] = 'unit-test-signing-key-not-for-production'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='p2-req-')
        self.store = auth_mod.AuthStore(self.tmp.name)
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True, PHASE2_AUTH_STORE=self.store)
        self.app.register_blueprint(phase2_auth_bp)
        self.app.register_blueprint(requests_bp)
        self.client = self.app.test_client()
        self.csrf = self.client.get('/api/auth/me').get_json()['csrf_token']

    def tearDown(self):
        self.tmp.cleanup()

    def _post(self, path, payload=None, token=None, csrf=None):
        headers = {'X-CSRF-Token': csrf or self.csrf}
        if token: headers['Authorization'] = 'Bearer ' + token
        return self.client.post(path, json=payload or {}, headers=headers)

    def _get(self, path, token=None):
        headers = {}
        if token: headers['Authorization'] = 'Bearer ' + token
        return self.client.get(path, headers=headers)

    def _login(self, username, password):
        r = self._post('/api/auth/login', {'username': username, 'password': password})
        j = r.get_json() or {}
        if r.status_code == 200 and j.get('data',{}).get('token'):
            self.csrf = j['csrf_token']
        return r

    def _make_admin(self):
        user, secret = self.store.create_admin('rootadmin','root@example.test',ADMIN_PASSWORD)
        r = self._login('rootadmin',ADMIN_PASSWORD)
        token = r.get_json()['data']['token']; csrf = r.get_json()['csrf_token']
        v = self._post('/api/auth/totp/verify', {'code': totp_code(secret, time.time())}, token=token, csrf=csrf)
        self.assertEqual(v.status_code, 200)
        return {'token': token, 'csrf': v.get_json()['csrf_token'] or csrf}

    def _approved_user(self):
        reg = self._post('/api/auth/register', {'username':'alice','email':'alice@example.test','password':PASSWORD})
        uid = reg.get_json()['data']['user']['id']
        admin = self._make_admin()
        ap = self._post(f'/api/auth/admin/approve/{uid}', {}, token=admin['token'], csrf=admin['csrf'])
        self.assertEqual(ap.status_code, 200)
        login = self._login('alice', PASSWORD)
        return {'token': login.get_json()['data']['token'], 'csrf': login.get_json()['csrf_token'], 'id': uid}

    def test_user_can_create_and_cancel_access_request(self):
        user = self._approved_user()
        r = self._post('/api/phase2/access-requests', {'resource':'sandbox-a','requested_permission':'view_logs','reason':'Need logs for investigation','duration_hours':24}, token=user['token'], csrf=user['csrf'])
        self.assertEqual(r.status_code, 201)
        req_id = r.get_json()['data']['request']['id']
        cancel = self._post(f'/api/phase2/access-requests/{req_id}/cancel', {}, token=user['token'], csrf=user['csrf'])
        self.assertEqual(cancel.status_code, 200)
        self.assertEqual(cancel.get_json()['data']['request']['status'], 'cancelled')

    def test_admin_can_approve_request_and_user_cannot_decide(self):
        user = self._approved_user()
        r = self._post('/api/phase2/access-requests', {'resource':'sandbox-a','requested_permission':'view_logs','reason':'Need logs for investigation','duration_hours':24}, token=user['token'], csrf=user['csrf'])
        req_id = r.get_json()['data']['request']['id']
        # user cannot decide
        no = self._post(f'/api/phase2/access-requests/{req_id}/decision', {'decision':'approved','note':'ok'}, token=user['token'], csrf=user['csrf'])
        self.assertEqual(no.status_code, 403)
        # admin decides
        admin2_user, secret2 = self.store.create_admin('root2','root2@example.test',ADMIN_PASSWORD)
        l = self._post('/api/auth/login', {'username':'root2','password':ADMIN_PASSWORD})
        token = l.get_json()['data']['token']; csrf=l.get_json()['csrf_token']
        v = self._post('/api/auth/totp/verify', {'code': totp_code(secret2, time.time())}, token=token, csrf=csrf)
        csrf2 = v.get_json()['csrf_token'] or csrf
        ok = self._post(f'/api/phase2/access-requests/{req_id}/decision', {'decision':'approved','note':'approved'}, token=token, csrf=csrf2)
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.get_json()['data']['request']['status'], 'approved')

    def test_support_ticket_flow(self):
        user = self._approved_user()
        r = self._post('/api/phase2/support-tickets', {'subject':'Need help','message':'I cannot access my container dashboard.'}, token=user['token'], csrf=user['csrf'])
        self.assertEqual(r.status_code, 201)
        tid = r.get_json()['data']['ticket']['id']
        admin_user, secret = self.store.create_admin('root3','root3@example.test',ADMIN_PASSWORD)
        l = self._post('/api/auth/login', {'username':'root3','password':ADMIN_PASSWORD})
        token=l.get_json()['data']['token']; csrf=l.get_json()['csrf_token']
        v=self._post('/api/auth/totp/verify',{'code':totp_code(secret,time.time())}, token=token, csrf=csrf)
        csrf2=v.get_json()['csrf_token'] or csrf
        rep = self._post(f'/api/phase2/support-tickets/{tid}/reply', {'reply':'We are looking into it.','status':'answered'}, token=token, csrf=csrf2)
        self.assertEqual(rep.status_code, 200)
        self.assertEqual(rep.get_json()['data']['ticket']['status'],'answered')

    def test_revoked_or_expired_request_permissions_are_removed(self):
        user = self._approved_user()
        r = self._post('/api/phase2/access-requests', {'resource':'sandbox-a','requested_permission':'view_logs','reason':'Need logs for investigation','duration_hours':1}, token=user['token'], csrf=user['csrf'])
        req_id = r.get_json()['data']['request']['id']
        # Use a fresh client for admin2 so login-cookie account-switch revocation does not invalidate the user's test session.
        c2 = self.app.test_client()
        csrf2 = c2.get('/api/auth/me').get_json()['csrf_token']
        admin2_user, secret2 = self.store.create_admin('root9','root9@example.test',ADMIN_PASSWORD)
        l = c2.post('/api/auth/login', json={'username':'root9','password':ADMIN_PASSWORD}, headers={'X-CSRF-Token': csrf2})
        token = l.get_json()['data']['token']; csrfA = l.get_json()['csrf_token']
        v = c2.post('/api/auth/totp/verify', json={'code': totp_code(secret2, time.time())}, headers={'Authorization': f'Bearer {token}', 'X-CSRF-Token': csrfA})
        csrfA = v.get_json().get('csrf_token') or csrfA
        ok = c2.post(f'/api/phase2/access-requests/{req_id}/decision', json={'decision':'approved','note':'ok'}, headers={'Authorization': f'Bearer {token}', 'X-CSRF-Token': csrfA})
        self.assertEqual(ok.status_code, 200)
        # expire manually
        with self.store._connection(write=True) as conn:
            conn.execute("UPDATE access_requests SET expires_at=? WHERE id=?", (time.time()-10, req_id))
        # trigger auth check which enforces expiry
        me = self._get('/api/auth/me', token=user['token'])
        self.assertEqual(me.status_code, 200)
        u = self.store.get_user(user['id'])
        self.assertNotIn('view_logs', u.get('permissions') or [])
        self.assertNotIn('sandbox-a', u.get('allowed_workloads') or [])

    def test_containers_and_alerts_endpoints_require_auth_and_return_shape(self):
        from phase2.api import phase2_bp
        app = Flask(__name__)
        app.config.update(TESTING=True, PHASE2_AUTH_STORE=self.store)
        app.register_blueprint(phase2_auth_bp)
        app.register_blueprint(phase2_bp)
        c = app.test_client()
        # unauthenticated
        r = c.get('/api/phase2/containers')
        self.assertEqual(r.status_code, 401)
        r2 = c.get('/api/phase2/alerts')
        self.assertEqual(r2.status_code, 401)
        # authenticated admin
        admin_user, secret = self.store.create_admin('root2','root2@example.test',ADMIN_PASSWORD)
        csrf0 = c.get('/api/auth/me').get_json()['csrf_token']
        l = c.post('/api/auth/login', json={'username':'root2','password':ADMIN_PASSWORD}, headers={'X-CSRF-Token': csrf0})
        token = l.get_json()['data']['token']; csrf=l.get_json()['csrf_token']
        v = c.post('/api/auth/totp/verify', json={'code': totp_code(secret, time.time())}, headers={'Authorization': f'Bearer {token}', 'X-CSRF-Token': csrf})
        csrf = v.get_json().get('csrf_token') or csrf
        cr = c.get('/api/phase2/containers', headers={'Authorization': f'Bearer {token}'})
        self.assertEqual(cr.status_code, 200)
        body = cr.get_json()['data']
        self.assertIn('containers', body)
        self.assertIsInstance(body['containers'], list)
        a = c.get('/api/phase2/alerts', headers={'Authorization': f'Bearer {token}'})
        self.assertEqual(a.status_code, 200)
        ab = a.get_json()['data']
        self.assertIn('items', ab)
        self.assertIn('count', ab)

    def test_admin_assigned_grants_preserved_when_temp_request_overlaps_and_expires(self):
        user = self._approved_user()
        # Simulate legitimate admin-assigned grant overlapping with a temporary request grant.
        with self.store._connection(write=True) as conn:
            conn.execute("UPDATE users SET permissions=?, allowed_workloads=? WHERE id=?",
                         ('["view_logs"]', '["sandbox-a"]', user['id']))
        r = self._post('/api/phase2/access-requests', {'resource':'sandbox-a','requested_permission':'view_logs','reason':'temporary overlap test','duration_hours':1}, token=user['token'], csrf=user['csrf'])
        self.assertEqual(r.status_code, 201)
        req_id = r.get_json()['data']['request']['id']
        c2 = self.app.test_client()
        csrf2 = c2.get('/api/auth/me').get_json()['csrf_token']
        admin2_user, secret2 = self.store.create_admin('root3','root3@example.test',ADMIN_PASSWORD)
        l = c2.post('/api/auth/login', json={'username':'root3','password':ADMIN_PASSWORD}, headers={'X-CSRF-Token': csrf2})
        token = l.get_json()['data']['token']; csrfA = l.get_json()['csrf_token']
        v = c2.post('/api/auth/totp/verify', json={'code': totp_code(secret2, time.time())}, headers={'Authorization': f'Bearer {token}', 'X-CSRF-Token': csrfA})
        csrfA = v.get_json().get('csrf_token') or csrfA
        ok = c2.post(f'/api/phase2/access-requests/{req_id}/decision', json={'decision':'approved','note':'ok'}, headers={'Authorization': f'Bearer {token}', 'X-CSRF-Token': csrfA})
        self.assertEqual(ok.status_code, 200)
        # Expire the temporary request; admin-assigned overlapping grant must remain.
        with self.store._connection(write=True) as conn:
            conn.execute("UPDATE access_requests SET expires_at=? WHERE id=?", (time.time()-10, req_id))
        me = self._get('/api/auth/me', token=user['token'])
        self.assertEqual(me.status_code, 200)
        u = self.store.get_user(user['id'])
        self.assertIn('view_logs', u.get('permissions') or [])
        self.assertIn('sandbox-a', u.get('allowed_workloads') or [])
