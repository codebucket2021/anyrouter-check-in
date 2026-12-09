#!/usr/bin/env python3
"""
AnyRouter.top 自动签到脚本
"""

import asyncio
import hashlib
import json
import os
import re
import sys
from datetime import datetime
from urllib.parse import urlparse

if hasattr(sys.stdout, 'reconfigure'):
	sys.stdout.reconfigure(line_buffering=True)
if hasattr(sys.stderr, 'reconfigure'):
	sys.stderr.reconfigure(line_buffering=True)

import httpx
from dotenv import load_dotenv

from utils.browser import (
	BrowserLoginResult,
	has_session_cookie,
	is_logged_in,
	launch_login_context,
	load_browser_login_settings,
	login_with_email_form,
	navigate_login_page,
	prepare_browser_page,
	save_login_screenshot,
	take_pending_screenshots,
	verify_browser_session,
	wait_for_waf_ready,
)
from utils.config import AccountConfig, AppConfig, ProviderConfig, load_accounts_config
from utils.debug import debug_print, is_debug_enabled
from utils.notify import notify
from utils.proxy import get_playwright_proxy, get_proxy_server

load_dotenv()

BALANCE_HASH_FILE = 'balance_hash.txt'
DEFAULT_USER_AGENT = (
	'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36'
)
_ALIYUN_ACW_POS = (
	0xF,
	0x23,
	0x1D,
	0x18,
	0x21,
	0x10,
	0x1,
	0x26,
	0xA,
	0x9,
	0x13,
	0x1F,
	0x28,
	0x1B,
	0x16,
	0x17,
	0x19,
	0xD,
	0x6,
	0xB,
	0x27,
	0x12,
	0x14,
	0x8,
	0xE,
	0x15,
	0x20,
	0x1A,
	0x2,
	0x1E,
	0x7,
	0x4,
	0x11,
	0x5,
	0x3,
	0x1C,
	0x22,
	0x25,
	0xC,
	0x24,
)
_ALIYUN_ACW_MASK = '3000176000856006061501533003690027800375'
_ALREADY_CHECKED_KEYWORDS = (
	'已经签到',
	'已签到',
	'重复签到',
	'already checked',
	'already signed',
	'checked in today',
)


def load_balance_hash():
	"""加载余额hash"""
	try:
		if os.path.exists(BALANCE_HASH_FILE):
			with open(BALANCE_HASH_FILE, 'r', encoding='utf-8') as f:
				return f.read().strip()
	except Exception:  # nosec B110
		pass
	return None


def save_balance_hash(balance_hash):
	"""保存余额hash"""
	try:
		with open(BALANCE_HASH_FILE, 'w', encoding='utf-8') as f:
			f.write(balance_hash)
	except Exception as e:
		print(f'Warning: Failed to save balance hash: {e}')


def generate_balance_hash(balances):
	"""生成余额数据的hash"""
	simple_balances = (
		{k: {'quota': v.get('quota'), 'used': v.get('used')} for k, v in balances.items()} if balances else {}
	)
	balance_json = json.dumps(simple_balances, sort_keys=True, separators=(',', ':'))
	return hashlib.sha256(balance_json.encode('utf-8')).hexdigest()[:16]


def parse_cookies(cookies_data):
	"""解析 cookies 数据"""
	if isinstance(cookies_data, dict):
		return cookies_data

	if isinstance(cookies_data, str):
		cookies_dict = {}
		for cookie in cookies_data.split(';'):
			if '=' in cookie:
				key, value = cookie.strip().split('=', 1)
				cookies_dict[key] = value
		return cookies_dict
	return {}


def solve_aliyun_acw_sc_v2(arg1: str) -> str:
	"""根据阿里云 ESA/WAF JS 挑战中的 arg1 计算 acw_sc__v2 cookie 值。"""
	ordered = [''] * len(_ALIYUN_ACW_POS)
	for idx, ch in enumerate(arg1):
		for z, pos in enumerate(_ALIYUN_ACW_POS):
			if pos == idx + 1:
				ordered[z] = ch
	reordered = ''.join(ordered)
	length = min(len(reordered), len(_ALIYUN_ACW_MASK))
	return ''.join(
		f'{int(reordered[i : i + 2], 16) ^ int(_ALIYUN_ACW_MASK[i : i + 2], 16):02x}' for i in range(0, length, 2)
	)


def _build_base_headers(domain: str) -> dict[str, str]:
	return {
		'User-Agent': DEFAULT_USER_AGENT,
		'Accept': 'application/json, text/plain, */*',
		'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
		'Accept-Encoding': 'gzip, deflate, br, zstd',
		'Referer': domain,
		'Origin': domain,
		'Connection': 'keep-alive',
		'Sec-Fetch-Dest': 'empty',
		'Sec-Fetch-Mode': 'cors',
		'Sec-Fetch-Site': 'same-origin',
	}


def _build_httpx_client_kwargs(account_name: str, *, use_proxy: bool = False, timeout: float = 30.0) -> dict:
	client_kwargs: dict = {'http2': True, 'timeout': timeout}
	proxy_url = get_proxy_server(use_proxy=use_proxy)
	if proxy_url:
		client_kwargs['proxy'] = proxy_url
		if is_debug_enabled():
			print(f'[INFO] {account_name}: HTTP client proxy enabled: {proxy_url}')
		else:
			print(f'[INFO] {account_name}: HTTP client proxy enabled')
	elif use_proxy:
		print(f'[WARN] {account_name}: Provider requires proxy but CHECKIN_PROXY_URL is not set')
	return client_kwargs


def get_waf_cookies_via_http(
	account_name: str,
	domain: str,
	login_url: str,
	required_cookies: list[str],
	*,
	use_proxy: bool = False,
) -> dict[str, str] | None:
	"""通过纯 HTTP 请求解算阿里云 ESA WAF 挑战并验证可用性，失败时返回 None 交由浏览器兜底。"""
	try:
		client_kwargs = _build_httpx_client_kwargs(account_name, use_proxy=use_proxy, timeout=15.0)
		host = urlparse(domain).hostname or ''
		headers = {'User-Agent': DEFAULT_USER_AGENT, 'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8'}

		with httpx.Client(**client_kwargs) as client:
			response = client.get(login_url, headers=headers)
			waf_cookies = {k: v for k, v in client.cookies.items() if k in required_cookies and v}

			if 'acw_sc__v2' in required_cookies and 'acw_sc__v2' not in waf_cookies:
				match = re.search(r"arg1='([0-9A-Fa-f]+)'", response.text)
				if match:
					acw_sc_v2 = solve_aliyun_acw_sc_v2(match.group(1))
					waf_cookies['acw_sc__v2'] = acw_sc_v2
					client.cookies.set('acw_sc__v2', acw_sc_v2, domain=host)

			missing = [c for c in required_cookies if c not in waf_cookies]
			if missing:
				debug_print(f'[INFO] {account_name}: HTTP WAF solver missing cookies: {missing}')
				return None

			verify_resp = client.get(f'{domain}/api/status', headers=headers)
			if verify_resp.status_code == 200:
				try:
					verify_data = verify_resp.json()
					if isinstance(verify_data, dict) and verify_data.get('success') is True:
						print(f'[SUCCESS] {account_name}: Successfully got {len(waf_cookies)} WAF cookies via HTTP')
						return waf_cookies
				except json.JSONDecodeError:
					pass

			debug_print(f'[INFO] {account_name}: HTTP WAF verification did not return valid /api/status JSON')
			return None
	except Exception as e:
		debug_print(f'[INFO] {account_name}: HTTP WAF solver failed ({e}), will fall back to browser')
		return None


async def get_waf_cookies_with_browser(
	account_name: str,
	login_url: str,
	required_cookies: list[str],
	*,
	use_proxy: bool = False,
) -> dict[str, str] | None:
	"""使用浏览器获取 WAF cookies"""
	from cloakbrowser import launch_async

	print(f'[PROCESSING] {account_name}: Starting browser to get WAF cookies...')

	launch_kwargs: dict = {'headless': True}
	proxy = get_playwright_proxy(use_proxy=use_proxy)
	if proxy:
		launch_kwargs['proxy'] = proxy
	browser = await launch_async(**launch_kwargs)

	try:
		page = await browser.new_page()
		await prepare_browser_page(page)
		print(f'[PROCESSING] {account_name}: Access login page to get initial cookies...')

		await page.goto(login_url, wait_until='domcontentloaded')
		await wait_for_waf_ready(page)

		cookies = await page.context.cookies()

		waf_cookies = {}
		for cookie in cookies:
			cookie_name = cookie.get('name')
			cookie_value = cookie.get('value')
			if cookie_name in required_cookies and cookie_value is not None:
				waf_cookies[cookie_name] = cookie_value

		print(f'[INFO] {account_name}: Got {len(waf_cookies)} WAF cookies')

		missing_cookies = [c for c in required_cookies if c not in waf_cookies]

		if missing_cookies:
			print(f'[FAILED] {account_name}: Missing WAF cookies: {missing_cookies}')
			await browser.close()
			return None

		print(f'[SUCCESS] {account_name}: Successfully got all WAF cookies')
		await browser.close()
		return waf_cookies

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred while getting WAF cookies: {e}')
		await browser.close()
		return None


async def get_waf_cookies(
	account_name: str,
	provider_config: ProviderConfig,
) -> dict[str, str] | None:
	"""优先通过纯 HTTP 获取 WAF cookies，失败时自动回退至浏览器。"""
	if not provider_config.needs_waf_cookies():
		return {}

	required_cookies = provider_config.waf_cookie_names or []
	login_url = f'{provider_config.domain}{provider_config.login_path}'
	waf_cookies = await asyncio.to_thread(
		get_waf_cookies_via_http,
		account_name,
		provider_config.domain,
		login_url,
		required_cookies,
		use_proxy=provider_config.use_proxy,
	)
	if waf_cookies:
		return waf_cookies

	print(f'[INFO] {account_name}: Falling back to browser for WAF cookies...')
	return await get_waf_cookies_with_browser(
		account_name,
		login_url,
		required_cookies,
		use_proxy=provider_config.use_proxy,
	)


def login_with_api(
	account_name: str,
	provider_config: ProviderConfig,
	username: str,
	password: str,
	waf_cookies: dict[str, str],
) -> tuple[BrowserLoginResult | None, bool]:
	"""通过新版 New API 登录接口直接换取 Bearer access_token。

	返回 (BrowserLoginResult | None, should_fallback_to_browser)。
	"""
	print(f'[PROCESSING] {account_name}: Logging in via API ({provider_config.login_api_path})...')
	client_kwargs = _build_httpx_client_kwargs(account_name, use_proxy=provider_config.use_proxy)

	try:
		with httpx.Client(**client_kwargs) as client:
			client.cookies.update(waf_cookies)
			headers = _build_base_headers(provider_config.domain)
			headers['Content-Type'] = 'application/json'

			login_url = f'{provider_config.domain}{provider_config.login_api_path}?turnstile='
			response = client.post(
				login_url,
				headers=headers,
				json={'username': username, 'password': password},
				timeout=30,
			)

			try:
				payload = response.json()
			except json.JSONDecodeError:
				print(f'[WARN] {account_name}: API login returned non-JSON response (HTTP {response.status_code})')
				return None, True

			if response.status_code == 200 and isinstance(payload, dict) and payload.get('success') is True:
				data = payload.get('data')
				if isinstance(data, dict):
					access_token = data.get('access_token')
					user = data.get('user') if isinstance(data.get('user'), dict) else data
					api_user = str(user['id']) if isinstance(user, dict) and user.get('id') is not None else None
					session_obj = data.get('session') if isinstance(data.get('session'), dict) else None
					raw_sid = session_obj.get('sid') if session_obj else None
					session_id = raw_sid if isinstance(raw_sid, str) and raw_sid else None
					merged_cookies = {**waf_cookies, **dict(client.cookies)}
					if isinstance(access_token, str) and access_token:
						success_msg = f'[SUCCESS] {account_name}: API login successful (Bearer token acquired)'
						if is_debug_enabled() and api_user:
							success_msg += f', api_user={api_user}'
						print(success_msg)
						return (
							BrowserLoginResult(
								cookies=merged_cookies,
								api_user=api_user,
								access_token=access_token,
								session_id=session_id,
							),
							False,
						)
					if data.get('verification_required') or data.get('flow_token'):
						print(f'[FAILED] {account_name}: API login requires 2FA/passkey verification')
						return None, False

			error_msg = ''
			if isinstance(payload, dict):
				error_msg = str(payload.get('message') or payload.get('msg') or payload.get('code') or 'Unknown error')
			else:
				error_msg = f'HTTP {response.status_code}'

			lower_err = error_msg.lower()
			if any(keyword in lower_err for keyword in ('turnstile', 'captcha', 'encrypt', 'waf')):
				print(f'[WARN] {account_name}: API login requires browser verification ({error_msg})')
				return None, True

			print(f'[FAILED] {account_name}: API login failed (HTTP {response.status_code}) - {error_msg}')
			return None, False
	except Exception as e:
		print(f'[WARN] {account_name}: API login request error: {e}')
		return None, True


async def login_with_credentials(
	account_name: str,
	provider_config,
	provider_name: str,
	email: str,
	password: str,
) -> BrowserLoginResult | None:
	"""使用邮箱密码通过浏览器登录，返回 cookies 与拦截到的 api user id。"""
	print(f'[PROCESSING] {account_name}: Logging in with email/password...')

	login_url = f'{provider_config.domain}{provider_config.login_path}'
	settings = load_browser_login_settings(
		account_name,
		provider_name,
		persist_profile=provider_config.persist_profile,
	)
	timeout_ms = settings.wait_timeout_ms

	debug_print(
		f'[INFO] {account_name}: Browser profile={settings.profile_dir}, '
		f'persist={settings.persist_profile}, headless={settings.headless}, '
		f'humanize={settings.humanize}, timeout={timeout_ms}ms'
	)

	print(
		f'[INFO] {account_name}: Provider proxy={"enabled" if provider_config.use_proxy else "disabled"} '
		f'({provider_name})'
	)

	try:
		context = await launch_login_context(settings, use_proxy=provider_config.use_proxy)
	except Exception as e:
		print(f'[FAILED] {account_name}: Browser launch failed: {e}')
		return None

	page = None
	try:
		page = await context.new_page()
		await prepare_browser_page(page)
		await navigate_login_page(
			page,
			login_url,
			timeout_ms,
			provider=provider_name,
			account_name=account_name,
		)

		if not await is_logged_in(page):
			if await has_session_cookie(page):
				print(f'[WARN] {account_name}: Stale session cookie on login page, forcing email login')
			await save_login_screenshot(page, provider_name, account_name, 'before-email-login')
			await login_with_email_form(
				page,
				email,
				password,
				timeout_ms,
				provider=provider_name,
				account_name=account_name,
			)
		else:
			print(f'[INFO] {account_name}: Browser profile already logged in')

		verify_path = '/dashboard' if provider_config.uses_bearer_auth() else '/console'
		verify_url = f'{provider_config.domain}{verify_path}'
		user_profile, access_token = await verify_browser_session(
			page,
			verify_url,
			timeout_ms,
			require_access_token=provider_config.uses_bearer_auth(),
		)
		if not user_profile or (provider_config.uses_bearer_auth() and not access_token):
			cookies = await context.cookies()
			cookie_names = [c.get('name') for c in cookies if c.get('name')]
			print(f'[FAILED] {account_name}: Login failed - user session not verified')
			debug_print(f'[INFO] {account_name}: Current URL: {page.url}')
			debug_print(f'[INFO] {account_name}: Got cookies: {cookie_names}')
			await save_login_screenshot(page, provider_name, account_name, 'not-authenticated')
			await context.close()
			return None

		cookies = await context.cookies()
		all_cookies = {
			cookie.get('name'): cookie.get('value') for cookie in cookies if cookie.get('name') and cookie.get('value')
		}
		api_user = str(user_profile['id']) if user_profile.get('id') is not None else None

		success_msg = f'[SUCCESS] {account_name}: Login successful, got {len(all_cookies)} cookies'
		if access_token:
			success_msg += ', bearer=true'
		if is_debug_enabled() and api_user:
			success_msg += f', api_user={api_user}'
		print(success_msg)
		await context.close()
		return BrowserLoginResult(cookies=all_cookies, api_user=api_user, access_token=access_token)

	except Exception as e:
		print(f'[FAILED] {account_name}: Error during login: {e}')
		if page is not None:
			await save_login_screenshot(page, provider_name, account_name, 'login-error')
		await context.close()
		return None


def get_user_info(client, headers, user_info_url: str):
	"""获取用户信息"""
	try:
		response = client.get(user_info_url, headers=headers, timeout=30)

		if response.status_code == 200:
			data = response.json()
			if data.get('success'):
				user_data = data.get('data', {})
				quota = round(user_data.get('quota', 0) / 500000, 2)
				used_quota = round(user_data.get('used_quota', 0) / 500000, 2)
				return {
					'success': True,
					'quota': quota,
					'used_quota': used_quota,
					'display': f':money: Current balance: ${quota}, Used: ${used_quota}',
				}
		return {'success': False, 'error': f'Failed to get user info: HTTP {response.status_code}'}
	except Exception as e:
		return {'success': False, 'error': f'Failed to get user info: {str(e)[:50]}...'}


async def prepare_cookies(account_name: str, provider_config: ProviderConfig, user_cookies: dict) -> dict | None:
	"""准备请求所需的 cookies（可能包含 WAF cookies）"""
	if provider_config.needs_waf_cookies():
		waf_cookies = await get_waf_cookies(account_name, provider_config)
		if not waf_cookies:
			print(f'[FAILED] {account_name}: Unable to get WAF cookies')
			return None
	else:
		print(f'[INFO] {account_name}: Bypass WAF not required, using user cookies directly')
		waf_cookies = {}

	return {**waf_cookies, **user_cookies}


def refresh_access_token(
	client,
	account_name: str,
	provider_config: ProviderConfig,
	headers: dict[str, str],
) -> tuple[str | None, str | None]:
	"""使用刷新 Cookie 调用 /api/user/auth/refresh 换取 Bearer access_token。"""
	refresh_url = f'{provider_config.domain}{provider_config.refresh_api_path}'
	print(f'[NETWORK] {account_name}: Refreshing access token via {provider_config.refresh_api_path}')
	try:
		response = client.post(refresh_url, headers=headers, timeout=30)
		if response.status_code == 200:
			payload = response.json()
			data = payload.get('data') if isinstance(payload, dict) else None
			if isinstance(payload, dict) and payload.get('success') is True and isinstance(data, dict):
				token = data.get('access_token')
				user = data.get('user') if isinstance(data.get('user'), dict) else None
				api_user = str(user['id']) if user and user.get('id') is not None else None
				if isinstance(token, str) and token:
					print(f'[SUCCESS] {account_name}: Refreshed Bearer access token')
					return token, api_user

		print(
			f'[FAILED] {account_name}: Failed to refresh access token (HTTP {response.status_code}). '
			'New API v1.0 rotates refresh cookies on each use; configure username/email + password instead.'
		)
		return None, None
	except Exception as e:
		print(f'[FAILED] {account_name}: Error refreshing access token: {str(e)[:80]}')
		return None, None


def logout_api_session(
	client,
	account_name: str,
	provider_config: ProviderConfig,
	headers: dict[str, str],
	*,
	session_id: str | None = None,
) -> None:
	"""签到结束后主动注销本次 API 临时登录会话，避免服务端活跃会话堆积。"""
	if not provider_config.logout_api_path:
		return
	logout_url = f'{provider_config.domain}{provider_config.logout_api_path}'
	logout_headers = headers.copy()
	if session_id:
		logout_headers['X-Auth-Session'] = session_id
	try:
		response = client.post(logout_url, headers=logout_headers, timeout=15)
		if response.status_code == 200:
			debug_print(f'[INFO] {account_name}: Temporary API session logged out')
		else:
			debug_print(f'[INFO] {account_name}: Session logout returned HTTP {response.status_code}')
	except Exception as e:
		debug_print(f'[INFO] {account_name}: Session logout skipped ({e})')


def get_checkin_status(
	client,
	account_name: str,
	provider_config: ProviderConfig,
	headers: dict[str, str],
) -> dict | None:
	"""查询当月签到状态（GET /api/user/checkin?month=YYYY-MM）。"""
	if not provider_config.checkin_status_path:
		return None
	month = datetime.now().strftime('%Y-%m')
	status_url = f'{provider_config.domain}{provider_config.checkin_status_path}?month={month}'
	try:
		response = client.get(status_url, headers=headers, timeout=30)
		if response.status_code == 200:
			payload = response.json()
			if isinstance(payload, dict) and payload.get('success') is True:
				data = payload.get('data')
				if isinstance(data, dict):
					return data
	except Exception as e:
		debug_print(f'[INFO] {account_name}: Failed to query check-in status: {e}')
	return None


def _is_already_checked_message(error_msg: str) -> bool:
	lower_msg = error_msg.lower()
	return any(keyword in lower_msg for keyword in _ALREADY_CHECKED_KEYWORDS)


def execute_check_in(client, account_name: str, provider_config: ProviderConfig, headers: dict):
	"""执行签到请求（支持新版 /api/user/checkin 状态预检与旧版兼容）。"""
	if provider_config.checkin_status_path:
		status_data = get_checkin_status(client, account_name, provider_config, headers)
		stats = status_data.get('stats') if isinstance(status_data, dict) else None
		if isinstance(stats, dict) and stats.get('checked_in_today') is True:
			today_str = datetime.now().strftime('%Y-%m-%d')
			today_award = None
			for rec in stats.get('records') or []:
				if isinstance(rec, dict) and rec.get('checkin_date') == today_str:
					today_award = rec.get('quota_awarded')
					break
			if isinstance(today_award, (int, float)) and today_award > 0:
				print(f'[SUCCESS] {account_name}: Already checked in today (+${today_award / 500000:.2f})')
			else:
				print(f'[SUCCESS] {account_name}: Already checked in today')
			return True

	print(f'[NETWORK] {account_name}: Executing check-in ({provider_config.sign_in_path})')

	checkin_headers = headers.copy()
	checkin_headers.update({'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'})

	sign_in_url = f'{provider_config.domain}{provider_config.sign_in_path}'
	response = client.post(sign_in_url, headers=checkin_headers, timeout=30)

	print(f'[RESPONSE] {account_name}: Response status code {response.status_code}')

	parsed_json: dict | None = None
	try:
		body = response.json()
		if isinstance(body, dict):
			parsed_json = body
	except json.JSONDecodeError:
		parsed_json = None

	if response.status_code == 200:
		if parsed_json is not None:
			if parsed_json.get('ret') == 1 or parsed_json.get('code') == 0 or parsed_json.get('success') is True:
				data = parsed_json.get('data')
				quota_awarded = data.get('quota_awarded') if isinstance(data, dict) else None
				if isinstance(quota_awarded, (int, float)) and quota_awarded > 0:
					print(f'[SUCCESS] {account_name}: Check-in successful! Awarded +${quota_awarded / 500000:.2f}')
				else:
					print(f'[SUCCESS] {account_name}: Check-in successful!')
				return True

			error_msg = str(parsed_json.get('msg') or parsed_json.get('message') or 'Unknown error')
			if _is_already_checked_message(error_msg):
				print(f'[SUCCESS] {account_name}: Already checked in today')
				return True
			print(f'[FAILED] {account_name}: Check-in failed - {error_msg}')
			return False

		if 'success' in response.text.lower():
			print(f'[SUCCESS] {account_name}: Check-in successful!')
			return True
		print(f'[FAILED] {account_name}: Check-in failed - Invalid response format')
		return False

	if parsed_json is not None:
		error_msg = str(parsed_json.get('msg') or parsed_json.get('message') or f'HTTP {response.status_code}')
		if _is_already_checked_message(error_msg):
			print(f'[SUCCESS] {account_name}: Already checked in today')
			return True
		print(f'[FAILED] {account_name}: Check-in failed - HTTP {response.status_code} ({error_msg})')
		return False

	print(f'[FAILED] {account_name}: Check-in failed - HTTP {response.status_code}')
	return False


def format_check_in_notification(detail: dict) -> str:
	"""格式化签到通知消息"""
	lines = [
		f'[CHECK-IN] {detail["name"]}',
		'  ━━━━━━━━━━━━━━━━━━━━',
		'  签到前',
		f'     余额: ${detail["before_quota"]:.2f}  |  累计消耗: ${detail["before_used"]:.2f}',
		'  签到后',
		f'     余额: ${detail["after_quota"]:.2f}  |  累计消耗: ${detail["after_used"]:.2f}',
	]

	has_reward = detail['check_in_reward'] != 0
	has_usage = detail['usage_increase'] != 0

	if has_reward or has_usage:
		lines.append('  ━━━━━━━━━━━━━━━━━━━━')

		if not has_reward and has_usage:
			lines.append('  今日已签到（期间有使用）')

		if has_reward:
			lines.append(f'  签到获得: +${detail["check_in_reward"]:.2f}')

		if has_usage:
			lines.append(f'  期间消耗: ${detail["usage_increase"]:.2f}')

		if detail['balance_change'] != 0:
			change_symbol = '+' if detail['balance_change'] > 0 else ''
			lines.append(f'  余额变化: {change_symbol}${detail["balance_change"]:.2f}')
	else:
		lines.extend(['  ━━━━━━━━━━━━━━━━━━━━', '  今日已签到，无变化'])

	return '\n'.join(lines)


async def check_in_account(account: AccountConfig, account_index: int, app_config: AppConfig):
	"""为单个账号执行签到操作"""
	account_name = account.get_display_name(account_index)
	print(f'\n[PROCESSING] Starting to process {account_name}')

	provider_config = app_config.get_provider(account.provider)
	if not provider_config:
		print(f'[FAILED] {account_name}: Provider "{account.provider}" not found in configuration')
		return False, None, None

	print(f'[INFO] {account_name}: Using provider "{account.provider}" ({provider_config.domain})')

	# 用户名/邮箱密码优先
	all_cookies = None
	resolved_api_user: str | None = None
	resolved_access_token: str | None = None
	resolved_session_id: str | None = None
	auth_method = None
	if account.has_login_credentials():
		login_identifier = account.get_login_identifier()
		assert login_identifier is not None and account.password is not None
		login_result: BrowserLoginResult | None = None

		if provider_config.uses_bearer_auth():
			print(f'[INFO] {account_name}: Attempting API username/password login (priority)...')
			waf_cookies = await get_waf_cookies(account_name, provider_config)
			should_fallback_to_browser = waf_cookies is None
			if waf_cookies is not None:
				login_result, should_fallback_to_browser = await asyncio.to_thread(
					login_with_api,
					account_name,
					provider_config,
					login_identifier,
					account.password,
					waf_cookies,
				)
				if login_result:
					auth_method = 'api password (bearer)'

			if login_result is None and should_fallback_to_browser:
				print(f'[INFO] {account_name}: Falling back to browser login...')
				login_result = await login_with_credentials(
					account_name,
					provider_config,
					account.provider,
					login_identifier,
					account.password,
				)
				if login_result:
					auth_method = 'browser password (bearer)'
		else:
			print(f'[INFO] {account_name}: Attempting email/password login (priority)...')
			login_result = await login_with_credentials(
				account_name,
				provider_config,
				account.provider,
				login_identifier,
				account.password,
			)
			if login_result:
				auth_method = 'email/password'

		if login_result:
			all_cookies = login_result.cookies
			resolved_api_user = login_result.api_user
			resolved_access_token = login_result.access_token
			resolved_session_id = login_result.session_id
		else:
			print(f'[FAILED] {account_name}: Password login failed, will not use stale session cookies')
			return False, None, None
	else:
		user_cookies = parse_cookies(account.cookies)
		if not user_cookies:
			print(f'[FAILED] {account_name}: Invalid configuration format')
			return False, None, None
		all_cookies = await prepare_cookies(account_name, provider_config, user_cookies)
		auth_method = 'refresh cookies (bearer)' if provider_config.uses_bearer_auth() else 'session cookies'

	if all_cookies is None or (not all_cookies and not resolved_access_token):
		return False, None, None

	print(f'[AUTH] {account_name}: Using auth method -> {auth_method}')

	return await asyncio.to_thread(
		run_check_in_requests,
		all_cookies,
		account,
		account_name,
		provider_config,
		api_user_override=resolved_api_user,
		access_token=resolved_access_token,
		session_id=resolved_session_id,
		cleanup_session=(auth_method == 'api password (bearer)'),
		use_proxy=provider_config.use_proxy,
	)


def run_check_in_requests(
	all_cookies: dict,
	account: AccountConfig,
	account_name: str,
	provider_config: ProviderConfig,
	*,
	api_user_override: str | None = None,
	access_token: str | None = None,
	session_id: str | None = None,
	cleanup_session: bool = False,
	use_proxy: bool = False,
) -> tuple[bool, dict | None, dict | None]:
	"""执行 HTTP 签到请求（同步，避免在 async 上下文中使用阻塞 httpx）。"""
	try:
		client_kwargs = _build_httpx_client_kwargs(account_name, use_proxy=use_proxy)

		with httpx.Client(**client_kwargs) as client:
			client.cookies.update(all_cookies)

			headers = _build_base_headers(provider_config.domain)

			api_user = api_user_override or account.api_user
			if provider_config.uses_bearer_auth():
				token = access_token
				if not token:
					token, refreshed_user = refresh_access_token(client, account_name, provider_config, headers)
					if not token:
						return False, None, None
					api_user = api_user or refreshed_user
				headers['Authorization'] = f'Bearer {token}'
			elif api_user:
				headers[provider_config.api_user_key] = api_user

			try:
				user_info_url = f'{provider_config.domain}{provider_config.user_info_path}'
				user_info_before = get_user_info(client, headers, user_info_url)
				if user_info_before and user_info_before.get('success'):
					print(user_info_before['display'])
				elif user_info_before:
					print(user_info_before.get('error', 'Unknown error'))

				if provider_config.needs_manual_check_in():
					success = execute_check_in(client, account_name, provider_config, headers)
					user_info_after = get_user_info(client, headers, user_info_url)
					return success, user_info_before, user_info_after

				user_info_after = get_user_info(client, headers, user_info_url)
				if user_info_after and user_info_after.get('success'):
					print(f'[INFO] {account_name}: Check-in completed automatically (triggered by user info request)')
					return True, user_info_before, user_info_after
				error = user_info_after.get('error', 'Unknown error') if user_info_after else 'Unknown error'
				print(f'[FAILED] {account_name}: Auto check-in failed - {error}')
				return False, user_info_before, user_info_after
			finally:
				if cleanup_session and provider_config.uses_bearer_auth() and 'Authorization' in headers:
					logout_api_session(
						client,
						account_name,
						provider_config,
						headers,
						session_id=session_id,
					)

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred during check-in process - {str(e)[:50]}...')
		return False, None, None


async def main():
	"""主函数"""
	if is_debug_enabled():
		print('[INFO] DEBUG_MODE enabled')
		proxy_server = os.getenv('CHECKIN_PROXY_URL', '').strip()
		if proxy_server:
			print(f'[INFO] Proxy endpoint available: {proxy_server} (enabled per provider use_proxy)')
		else:
			print('[INFO] CHECKIN_PROXY_URL not set; providers with use_proxy=true will run without proxy')
	else:
		print('[INFO] Debug mode disabled (set DEBUG_MODE=true to enable screenshots and verbose logs)')

	print('[SYSTEM] AnyRouter.top multi-account auto check-in script started')
	print(f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')

	app_config = AppConfig.load_from_env()
	print(f'[INFO] Loaded {len(app_config.providers)} provider configuration(s)')
	if is_debug_enabled():
		for provider_name, provider in sorted(app_config.providers.items()):
			print(f'[INFO] Provider "{provider_name}": use_proxy={provider.use_proxy}')

	accounts = load_accounts_config()
	if not accounts:
		error_msg = '[FAILED] Unable to load account configuration, program exits'
		print(error_msg)
		notify.push_message('AnyRouter Check-in Alert', error_msg, msg_type='text')
		sys.exit(1)

	print(f'[INFO] Found {len(accounts)} account configurations')

	last_balance_hash = load_balance_hash()

	success_count = 0
	total_count = len(accounts)
	notification_content = []
	current_balances = {}
	account_check_in_details = {}
	need_notify = False
	balance_changed = False

	for i, account in enumerate(accounts):
		account_key = f'account_{i + 1}'
		try:
			success, user_info_before, user_info_after = await check_in_account(account, i, app_config)
			if success:
				success_count += 1

			should_notify_this_account = False

			if not success:
				should_notify_this_account = True
				need_notify = True
				account_name = account.get_display_name(i)
				print(f'[NOTIFY] {account_name} failed, will send notification')

			if user_info_after and user_info_after.get('success'):
				current_quota = user_info_after['quota']
				current_used = user_info_after['used_quota']
				current_balances[account_key] = {'quota': current_quota, 'used': current_used}

				if user_info_before and user_info_before.get('success'):
					before_quota = user_info_before['quota']
					before_used = user_info_before['used_quota']
					after_quota = user_info_after['quota']
					after_used = user_info_after['used_quota']

					total_before = before_quota + before_used
					total_after = after_quota + after_used

					check_in_reward = total_after - total_before
					usage_increase = after_used - before_used
					balance_change = after_quota - before_quota

					account_check_in_details[account_key] = {
						'name': account.get_display_name(i),
						'before_quota': before_quota,
						'before_used': before_used,
						'after_quota': after_quota,
						'after_used': after_used,
						'check_in_reward': check_in_reward,
						'usage_increase': usage_increase,
						'balance_change': balance_change,
						'success': success,
					}

			if should_notify_this_account:
				account_name = account.get_display_name(i)
				status = '[SUCCESS]' if success else '[FAIL]'
				account_result = f'{status} {account_name}'
				if user_info_after and user_info_after.get('success'):
					account_result += f'\n{user_info_after["display"]}'
				elif user_info_after:
					account_result += f'\n{user_info_after.get("error", "Unknown error")}'
				notification_content.append(account_result)

		except Exception as e:
			account_name = account.get_display_name(i)
			print(f'[FAILED] {account_name} processing exception: {e}')
			need_notify = True
			notification_content.append(f'[FAIL] {account_name} exception: {str(e)[:50]}...')

	current_balance_hash = generate_balance_hash(current_balances) if current_balances else None
	if current_balance_hash:
		if last_balance_hash is None:
			balance_changed = True
			need_notify = True
			print('[NOTIFY] First run detected, will send notification with current balances')
		elif current_balance_hash != last_balance_hash:
			balance_changed = True
			need_notify = True
			print('[NOTIFY] Balance changes detected, will send notification')
		else:
			print('[INFO] No balance changes detected')

	if balance_changed:
		for i, account in enumerate(accounts):
			account_key = f'account_{i + 1}'
			if account_key in account_check_in_details:
				detail = account_check_in_details[account_key]
				account_name = detail['name']
				account_result = format_check_in_notification(detail)
				if not any(account_name in item for item in notification_content):
					notification_content.append(account_result)

	if current_balance_hash:
		save_balance_hash(current_balance_hash)

	if need_notify and notification_content:
		summary = [
			'[STATS] Check-in result statistics:',
			f'[SUCCESS] Success: {success_count}/{total_count}',
			f'[FAIL] Failed: {total_count - success_count}/{total_count}',
		]

		if success_count == total_count:
			summary.append('[SUCCESS] All accounts check-in successful!')
		elif success_count > 0:
			summary.append('[WARN] Some accounts check-in successful')
		else:
			summary.append('[ERROR] All accounts check-in failed')

		time_info = f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}'

		notify_content = '\n\n'.join([time_info, '\n'.join(notification_content), '\n'.join(summary)])
		screenshot_paths = take_pending_screenshots() if is_debug_enabled() else []
		if screenshot_paths:
			github_run_id = os.getenv('GITHUB_RUN_ID', '').strip()
			github_repo = os.getenv('GITHUB_REPOSITORY', '').strip()
			screenshot_hint = f'[SCREENSHOT] {len(screenshot_paths)} debug screenshot(s) saved'
			if github_run_id and github_repo:
				run_url = f'https://github.com/{github_repo}/actions/runs/{github_run_id}'
				screenshot_hint += f'. Download artifact `checkin-screenshots-{github_run_id}` from: {run_url}'
			else:
				screenshot_hint += ' to `checkin_screenshots/`'
			notify_content += f'\n\n{screenshot_hint}'

		print(notify_content)
		notify.push_message('AnyRouter Check-in Alert', notify_content, msg_type='text')
		print('[NOTIFY] Notification sent due to failures or balance changes')
	else:
		print('[INFO] All accounts successful and no balance changes detected, notification skipped')

	sys.exit(0 if success_count > 0 else 1)


def run_main():
	"""运行主函数的包装函数"""
	try:
		asyncio.run(main())
	except KeyboardInterrupt:
		print('\n[WARNING] Program interrupted by user')
		sys.exit(1)
	except Exception as e:
		print(f'\n[FAILED] Error occurred during program execution: {e}')
		sys.exit(1)


if __name__ == '__main__':
	run_main()
