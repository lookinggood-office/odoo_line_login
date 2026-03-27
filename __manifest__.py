{
    'name': 'LINE Login Odoo',
    'version': '1.0',
    'category': 'Authentication',
    'summary': 'Allows users to login using LINE account.',
    'author': 'LookingGood App Odoo',
    'website': 'https://lookinggood.odoo.com',
    'depends': ['base', 'auth_oauth'],
    'data': [
        'data/auth_oauth_data.xml',
        'views/login_templates.xml',
    ],
    'installable': True,
    'application': True,
    'auto_install': False,
}