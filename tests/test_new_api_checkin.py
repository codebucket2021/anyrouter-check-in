import json
from datetime import datetime

import checkin
from utils.config import AccountConfig, ProviderConfig, load_accounts_config


class FakeResponse:
	def __init__(self, status_code: int, payload=None, text: str = ''):
		self.status_code = status_code
		self._payload = payload
		self.text = text if text else (json.dumps(payload) if payload is not None else '')

	def json(self):
		if self._payload is None:
			raise json.JSONDecodeError('Expecting value', self.text, 0)
		return self._payload


class FakeClient:
	def __init__(self, get_responses=None, post_responses=None):
		self.get_responses = list(get_responses or [])
		self.post_responses = list(post_responses or [])
		self.calls = []
		self.cookies = {}

	def __enter__(self):
		return self

	def __exit__(self, exc_type, exc, tb):
		return False

	def get(self, url, headers=None, timeout=None):
		self.calls.append(('GET', url, dict(headers or {})))
		return self.get_responses.pop(0)

	def post(self, url, headers=None, json=None, timeout=None):
		self.calls.append(('POST', url, dict(headers or {}), json))
		return self.post_responses.pop(0)


def _make_bearer_provider() -> ProviderConfig:
	return ProviderConfig(
		name='anyrouter',
		domain='https://anyrouter.top',
		login_path='/sign-in',
		sign_in_path='/api/user/checkin',
		checkin_status_path='/api/user/checkin',
		user_info_path='/api/user/self',
		auth_mode='bearer',
		login_api_path='/api/user/login',
		refresh_api_path='/api/user/auth/refresh',
		bypass_method='waf_cookies',
		waf_cookie_names=['acw_tc', 'cdn_sec_tc', 'acw_sc__v2'],
	)


def test_load_accounts_config_supports_username_without_api_user(monkeypatch):
	monkeypatch.setenv(
		'ANYROUTER_ACCOUNTS',
		json.dumps([{'name': 'linux.do', 'username': 'linuxdo_152506', 'password': 'secret'}]),
	)

	accounts = load_accounts_config()

	assert accounts is not None
	assert len(accounts) == 1
	assert accounts[0].username == 'linuxdo_152506'
	assert accounts[0].get_login_identifier() == 'linuxdo_152506'
	assert accounts[0].has_login_credentials() is True
	assert accounts[0].api_user is None


def test_solve_aliyun_acw_sc_v2_is_deterministic():
	result = checkin.solve_aliyun_acw_sc_v2('9F57D1137E1A0757D9976278939F17E2A6B8CFBC')

	assert len(result) == 40
	assert all(ch in '0123456789abcdef' for ch in result)
	assert result == checkin.solve_aliyun_acw_sc_v2('9F57D1137E1A0757D9976278939F17E2A6B8CFBC')


def test_login_with_api_success(monkeypatch):
	provider = _make_bearer_provider()
	fake_client = FakeClient(
		post_responses=[
			FakeResponse(
				200,
				{
					'success': True,
					'data': {
						'access_token': 'tok-123',
						'token_type': 'Bearer',
						'user': {'id': 152508, 'username': 'linuxdo_152506'},
						'session': {'sid': 'sid-abc'},
					},
				},
			)
		]
	)
	monkeypatch.setattr(checkin.httpx, 'Client', lambda **kwargs: fake_client)

	result, fallback = checkin.login_with_api(
		'linux.do',
		provider,
		'linuxdo_152506',
		'secret',
		{'acw_tc': '1', 'cdn_sec_tc': '2', 'acw_sc__v2': '3'},
	)

	assert fallback is False
	assert result is not None
	assert result.access_token == 'tok-123'
	assert result.api_user == '152508'
	assert result.session_id == 'sid-abc'
	assert fake_client.calls[0][0] == 'POST'
	assert fake_client.calls[0][1] == 'https://anyrouter.top/api/user/login?turnstile='
	assert fake_client.calls[0][3] == {'username': 'linuxdo_152506', 'password': 'secret'}


def test_login_with_api_wrong_password_does_not_fallback(monkeypatch):
	provider = _make_bearer_provider()
	fake_client = FakeClient(
		post_responses=[FakeResponse(200, {'success': False, 'message': 'Invalid username or password'})]
	)
	monkeypatch.setattr(checkin.httpx, 'Client', lambda **kwargs: fake_client)

	result, fallback = checkin.login_with_api('linux.do', provider, 'linuxdo_152506', 'wrong', {'acw_tc': '1'})

	assert result is None
	assert fallback is False


def test_login_with_api_turnstile_triggers_browser_fallback(monkeypatch):
	provider = _make_bearer_provider()
	fake_client = FakeClient(
		post_responses=[FakeResponse(200, {'success': False, 'message': 'Turnstile verification required'})]
	)
	monkeypatch.setattr(checkin.httpx, 'Client', lambda **kwargs: fake_client)

	result, fallback = checkin.login_with_api('linux.do', provider, 'linuxdo_152506', 'secret', {'acw_tc': '1'})

	assert result is None
	assert fallback is True


def test_execute_check_in_skips_post_when_already_checked_in_today():
	provider = _make_bearer_provider()
	today = datetime.now().strftime('%Y-%m-%d')
	fake_client = FakeClient(
		get_responses=[
			FakeResponse(
				200,
				{
					'success': True,
					'data': {
						'stats': {
							'checked_in_today': True,
							'records': [{'checkin_date': today, 'quota_awarded': 12500000}],
						}
					},
				},
			)
		]
	)

	ok = checkin.execute_check_in(fake_client, 'linux.do', provider, {'Authorization': 'Bearer tok'})

	assert ok is True
	assert len(fake_client.calls) == 1
	assert fake_client.calls[0][0] == 'GET'
	assert '/api/user/checkin?month=' in fake_client.calls[0][1]


def test_execute_check_in_posts_when_not_checked_in_today():
	provider = _make_bearer_provider()
	fake_client = FakeClient(
		get_responses=[
			FakeResponse(
				200,
				{'success': True, 'data': {'stats': {'checked_in_today': False, 'records': []}}},
			)
		],
		post_responses=[FakeResponse(200, {'success': True, 'data': {'quota_awarded': 12500000}})],
	)

	ok = checkin.execute_check_in(fake_client, 'linux.do', provider, {'Authorization': 'Bearer tok'})

	assert ok is True
	assert [call[0] for call in fake_client.calls] == ['GET', 'POST']
	assert fake_client.calls[1][1] == 'https://anyrouter.top/api/user/checkin'


def test_run_check_in_requests_bearer_sends_authorization_header(monkeypatch):
	provider = _make_bearer_provider()
	account = AccountConfig(cookies=None, username='linuxdo_152506', password='secret', name='linux.do')
	fake_client = FakeClient(
		get_responses=[
			FakeResponse(200, {'success': True, 'data': {'quota': 50000000, 'used_quota': 10000000}}),
			FakeResponse(200, {'success': True, 'data': {'stats': {'checked_in_today': False, 'records': []}}}),
			FakeResponse(200, {'success': True, 'data': {'quota': 62500000, 'used_quota': 10000000}}),
		],
		post_responses=[FakeResponse(200, {'success': True, 'data': {'quota_awarded': 12500000}})],
	)
	monkeypatch.setattr(checkin.httpx, 'Client', lambda **kwargs: fake_client)

	success, before, after = checkin.run_check_in_requests(
		{'acw_tc': '1'},
		account,
		'linux.do',
		provider,
		api_user_override='152508',
		access_token='tok-xyz',
	)

	assert success is True
	assert before is not None and before['quota'] == 100.0
	assert after is not None and after['quota'] == 125.0
	for call in fake_client.calls:
		assert call[2].get('Authorization') == 'Bearer tok-xyz'
		assert 'new-api-user' not in call[2]


def test_run_check_in_requests_bearer_refreshes_token_when_using_cookies(monkeypatch):
	provider = _make_bearer_provider()
	account = AccountConfig(cookies={'refresh': 'abc'}, api_user='152508', name='cookie-acct')
	fake_client = FakeClient(
		post_responses=[
			FakeResponse(
				200,
				{
					'success': True,
					'data': {'access_token': 'refreshed-tok', 'user': {'id': 152508}},
				},
			),
			FakeResponse(200, {'success': True, 'data': {'quota_awarded': 5000000}}),
		],
		get_responses=[
			FakeResponse(200, {'success': True, 'data': {'quota': 50000000, 'used_quota': 0}}),
			FakeResponse(200, {'success': True, 'data': {'stats': {'checked_in_today': False, 'records': []}}}),
			FakeResponse(200, {'success': True, 'data': {'quota': 55000000, 'used_quota': 0}}),
		],
	)
	monkeypatch.setattr(checkin.httpx, 'Client', lambda **kwargs: fake_client)

	success, before, after = checkin.run_check_in_requests(
		{'acw_tc': '1', 'refresh': 'abc'},
		account,
		'cookie-acct',
		provider,
	)

	assert success is True
	assert fake_client.calls[0][1] == 'https://anyrouter.top/api/user/auth/refresh'
	assert fake_client.calls[1][2].get('Authorization') == 'Bearer refreshed-tok'
	assert before is not None and after is not None and after['quota'] == 110.0


def test_run_check_in_requests_legacy_cookie_keeps_new_api_user_header(monkeypatch):
	provider = ProviderConfig(
		name='agentrouter',
		domain='https://agentrouter.org',
		sign_in_path=None,
		auth_mode='legacy_cookie',
	)
	account = AccountConfig(cookies={'session': 'old'}, api_user='99999', provider='agentrouter', name='legacy')
	fake_client = FakeClient(
		get_responses=[
			FakeResponse(200, {'success': True, 'data': {'quota': 5000000, 'used_quota': 500000}}),
			FakeResponse(200, {'success': True, 'data': {'quota': 5000000, 'used_quota': 500000}}),
		]
	)
	monkeypatch.setattr(checkin.httpx, 'Client', lambda **kwargs: fake_client)

	success, before, after = checkin.run_check_in_requests(
		{'session': 'old'},
		account,
		'legacy',
		provider,
	)

	assert success is True
	assert before is not None and after is not None
	assert fake_client.calls[0][2].get('new-api-user') == '99999'
	assert 'Authorization' not in fake_client.calls[0][2]


def test_run_check_in_requests_logs_out_temporary_api_session(monkeypatch):
	provider = _make_bearer_provider()
	account = AccountConfig(cookies=None, username='linuxdo_152506', password='secret', name='linux.do')
	fake_client = FakeClient(
		get_responses=[
			FakeResponse(200, {'success': True, 'data': {'quota': 50000000, 'used_quota': 10000000}}),
			FakeResponse(200, {'success': True, 'data': {'stats': {'checked_in_today': True, 'records': []}}}),
			FakeResponse(200, {'success': True, 'data': {'quota': 50000000, 'used_quota': 10000000}}),
		],
		post_responses=[FakeResponse(200, {'success': True})],
	)
	monkeypatch.setattr(checkin.httpx, 'Client', lambda **kwargs: fake_client)

	success, _, _ = checkin.run_check_in_requests(
		{'acw_tc': '1'},
		account,
		'linux.do',
		provider,
		api_user_override='152508',
		access_token='tok-xyz',
		session_id='sid-temp',
		cleanup_session=True,
	)

	assert success is True
	logout_call = fake_client.calls[-1]
	assert logout_call[0] == 'POST'
	assert logout_call[1] == 'https://anyrouter.top/api/user/auth/logout'
	assert logout_call[2].get('Authorization') == 'Bearer tok-xyz'
	assert logout_call[2].get('X-Auth-Session') == 'sid-temp'
