import json

from utils.config import AppConfig, ProviderConfig


def test_builtin_provider_profile_persistence_defaults(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	config = AppConfig.load_from_env()

	assert config.providers['anyrouter'].persist_profile is True
	assert config.providers['agentrouter'].persist_profile is False


def test_provider_profile_persistence_can_override_builtin(monkeypatch):
	monkeypatch.setenv(
		'PROVIDERS',
		json.dumps(
			{
				'anyrouter': {'domain': 'https://anyrouter.top', 'persist_profile': False},
				'agentrouter': {'domain': 'https://agentrouter.org', 'persist_profile': True},
			}
		),
	)

	config = AppConfig.load_from_env()

	assert config.providers['anyrouter'].persist_profile is False
	assert config.providers['agentrouter'].persist_profile is True


def test_custom_provider_profile_persistence_defaults_to_false(monkeypatch):
	monkeypatch.setenv('PROVIDERS', json.dumps({'custom': {'domain': 'https://custom.example.com'}}))

	config = AppConfig.load_from_env()

	assert config.providers['custom'].persist_profile is False


def test_provider_from_dict_inherits_profile_persistence_from_defaults():
	defaults = ProviderConfig(name='custom', domain='https://old.example.com', persist_profile=True)

	provider = ProviderConfig.from_dict(
		'custom',
		{'domain': 'https://new.example.com'},
		defaults=defaults,
	)

	assert provider.persist_profile is True


def test_builtin_anyrouter_uses_new_api_bearer_defaults(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	config = AppConfig.load_from_env()
	anyrouter = config.providers['anyrouter']
	agentrouter = config.providers['agentrouter']

	assert anyrouter.login_path == '/sign-in'
	assert anyrouter.sign_in_path == '/api/user/checkin'
	assert anyrouter.checkin_status_path == '/api/user/checkin'
	assert anyrouter.auth_mode == 'bearer'
	assert anyrouter.uses_bearer_auth() is True
	assert anyrouter.login_api_path == '/api/user/login'
	assert anyrouter.refresh_api_path == '/api/user/auth/refresh'

	assert agentrouter.auth_mode == 'legacy_cookie'
	assert agentrouter.uses_bearer_auth() is False
	assert agentrouter.sign_in_path is None


def test_provider_override_inherits_domain_and_auth_mode(monkeypatch):
	monkeypatch.setenv('PROVIDERS', json.dumps({'anyrouter': {'use_proxy': True}}))

	config = AppConfig.load_from_env()
	anyrouter = config.providers['anyrouter']

	assert anyrouter.domain == 'https://anyrouter.top'
	assert anyrouter.use_proxy is True
	assert anyrouter.auth_mode == 'bearer'
	assert anyrouter.sign_in_path == '/api/user/checkin'
