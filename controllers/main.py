import logging
import json
import werkzeug
import requests
import os

from odoo import http
from odoo.http import request

_logger = logging.getLogger(__name__)

LINE_AUTH_URL = "https://access.line.me/oauth2/v2.1/authorize"
LINE_TOKEN_URL = "https://api.line.me/oauth2/v2.1/token"
LINE_PROFILE_URL = "https://api.line.me/v2/profile"

class LineLoginController(http.Controller):

    @http.route('/odoolinelogin/login', type='http', auth='public', website=True, sitemap=False)
    def line_login(self, **kw):
        provider = request.env['auth.oauth.provider'].sudo().search([('name', '=', 'LINE')], limit=1)
        if not provider or not provider.enabled or not provider.client_id:
            return werkzeug.utils.redirect('/web/login?error=line_not_configured')

        client_id = provider.client_id

        # The redirect_uri must match exactly what's registered in LINE Developer Console
        redirect_uri = request.httprequest.url_root.rstrip('/') + '/odoolinelogin/callback'
        state = kw.get('state', 'default_state')

        auth_url = (
            f"{LINE_AUTH_URL}?response_type=code"
            f"&client_id={client_id}"
            f"&redirect_uri={werkzeug.urls.url_quote(redirect_uri)}"
            f"&state={state}"
            f"&scope=profile%20openid%20email"
        )
        return werkzeug.utils.redirect(auth_url)

    @http.route('/odoolinelogin/callback', type='http', auth='public', website=True, sitemap=False)
    def line_callback(self, **kw):
        code = kw.get('code')
        error = kw.get('error')

        if error:
            _logger.error("LINE Login Error: %s", kw.get('error_description'))
            return werkzeug.utils.redirect('/web/login?error=line_login_failed')

        if not code:
            return werkzeug.utils.redirect('/web/login')

        provider = request.env['auth.oauth.provider'].sudo().search([('name', '=', 'LINE')], limit=1)
        if not provider or not provider.enabled or not provider.client_id or not provider.client_secret:
            return werkzeug.utils.redirect('/web/login?error=line_not_configured')

        client_id = provider.client_id
        client_secret = provider.client_secret
        redirect_uri = request.httprequest.url_root.rstrip('/') + '/odoolinelogin/callback'

        # 1. Exchange 'code' for 'access_token'
        token_data = {
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect_uri,
            'client_id': client_id,
            'client_secret': client_secret
        }
        headers = {'Content-Type': 'application/x-www-form-urlencoded'}
        token_res = requests.post(LINE_TOKEN_URL, data=token_data, headers=headers)

        if token_res.status_code != 200:
            _logger.error("Failed to get LINE token: %s", token_res.text)
            return werkzeug.utils.redirect('/web/login?error=line_token_error')

        token_json = token_res.json()
        access_token = token_json.get('access_token')

        # 2. Use 'access_token' to get user profile
        profile_headers = {'Authorization': f'Bearer {access_token}'}
        profile_res = requests.get(LINE_PROFILE_URL, headers=profile_headers)

        if profile_res.status_code != 200:
            _logger.error("Failed to get LINE profile: %s", profile_res.text)
            return werkzeug.utils.redirect('/web/login?error=line_profile_error')

        profile_json = profile_res.json()
        line_user_id = profile_json.get('userId')
        line_name = profile_json.get('displayName')

        if not line_user_id:
            _logger.error("LINE profile did not contain userId.")
            return werkzeug.utils.redirect('/web/login?error=line_missing_userid')

        # 3. Authenticate User into Odoo
        try:
            validation = {
                'user_id': line_user_id,
                'name': line_name,
                'email': f'{line_user_id}@line.oauth'
            }
            params = {
                'access_token': access_token,
                'state': kw.get('state', '{}'),
            }

            login = request.env['res.users'].sudo()._auth_oauth_signin(provider.id, validation, params)

            if not login:
                return werkzeug.utils.redirect('/web/login?error=line_auth_failed_no_user')

            request.env.cr.commit()

            # Safely extract the target database from Odoo's OAuth state parameter
            state_str = kw.get('state', '{}')
            try:
                state_data = json.loads(state_str)
                dbname = state_data.get('d')
            except Exception:
                dbname = None

            if not dbname:
                dbname = request.session.db

            request.session.db = dbname

            # Bypassing the evolving Session.authenticate() signature.
            # _auth_oauth_signin already safely verified the user. We just set the session directly!
            user = request.env['res.users'].sudo().search([('login', '=', login)], limit=1)
            if not user:
                return werkzeug.utils.redirect('/web/login?error=line_auth_failed_user_lookup')

            # --- AUTO-GRANT INTERNAL USER PERMISSIONS FOR LINE LOGINS ---
            group_user = request.env.ref('base.group_user', raise_if_not_found=False)
            group_portal = request.env.ref('base.group_portal', raise_if_not_found=False)

            if group_user and group_user not in user.group_ids:
                updates = [(4, group_user.id)]
                if group_portal and group_portal in user.group_ids:
                    updates.append((3, group_portal.id))
                user.sudo().write({'group_ids': updates})

            request.session.uid = user.id
            if hasattr(user, '_compute_session_token'):
                request.session.session_token = user.sudo()._compute_session_token(request.session.sid)

            request.update_env(user=user.id)


        except Exception as e:
            _logger.exception("LINE Login auth error")
            return werkzeug.utils.redirect('/web/login?error=line_auth_failed')

        return werkzeug.utils.redirect('/web')

    @http.route('/odoolinelogin/debug', type='http', auth='public')
    def debug_oauth(self):
        import inspect
        try:
            from odoo.addons.auth_oauth.controllers.main import OAuthLogin
            source = inspect.getsource(OAuthLogin.signin)
            return request.make_response(source, headers=[('Content-Type', 'text/plain')])
        except Exception as e:
            return request.make_response(str(e))