from pydal import DAL, Field
from pydal.validators import IS_EMAIL
from . import config

db = DAL(config.DB_URI, folder='databases')

db.define_table('user',
    Field('email', requires=[IS_EMAIL()], unique=True),
    Field('password')
)

db.define_table('refresh_token',
    Field('user', db.user),
    Field('token')
)
