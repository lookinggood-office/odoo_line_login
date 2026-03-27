from odoo import models, fields

class ResUsers(models.Model):
    _inherit = 'res.users'

    line_user_id = fields.Char(string='LINE User ID', copy=False, index=True)

class AuthOAuthProvider(models.Model):
    _inherit = 'auth.oauth.provider'

    client_secret = fields.Char(string='Client Secret', help="Used for LINE Login OAuth 2.0 Code Flow")