import jwt
from .. import config

config.DB_URI = 'sqlite:memory:'

from .. import app
from .. import db
from ..services import auth

class Response:
    def __init__(self):
        self.status_code = 200

def test_register():
    response = Response()
    user = app.register('user1@gmail.com', 'Teste123!', response)
    assert response.status_code == 200
    assert user.get('id')

def test_register_email():
    response = Response()
    user = app.register('user1@', 'Teste123!', response)
    assert response.status_code == 400
    assert not user.get('id')

def test_register_password():
    response = Response()
    user = app.register('user1.1@gmail.com', 'Teste', response)
    assert response.status_code == 400
    assert not user.get('id')

def test_register_duplicated():
    response = Response()
    user = app.register('user1.2@gmail.com', 'Teste123!', response)
    assert response.status_code == 200
    assert user.get('id')
    response = Response()
    user = app.register('user1.2@gmail.com', 'Teste123!', response)
    assert response.status_code == 400
    assert not user.get('id')

def test_login():
    response = Response()
    user = app.register('user2@gmail.com', 'Teste123!', response)
    login = app.login('user2@gmail.com', 'Teste123!', response)
    assert login.get('refresh_token')
    assert login.get('access_token')
    assert jwt.decode(login.get('refresh_token'), config.JWT_SECRET, algorithms=["HS256"])
    login_data = jwt.decode(login.get('access_token'), config.JWT_SECRET, algorithms=["HS256"])
    assert login_data.get('id') == user.get('id')
    assert login_data.get('email') == 'user2@gmail.com'

def test_invalid_login():
    response = Response()
    user = app.register('user2.1@gmail.com', 'Teste123!', response)
    login = app.login('user2.1@gmail.com', 'Teste123', response)
    assert not login.get('access_token')
    assert response.status_code == 400
    response = Response()
    login = app.login('user2.non@gmail.com', 'Teste123!', response)
    assert not login.get('access_token')
    assert response.status_code == 400

def test_refresh():
    response = Response()
    user = app.register('user3@gmail.com', 'Teste123!', response)
    login = app.login('user3@gmail.com', 'Teste123!', response)
    refresh = app.refresh(login.get('refresh_token'), response)
    assert refresh.get('access_token')
    assert jwt.decode(login.get('refresh_token'), config.JWT_SECRET, algorithms=["HS256"])

def test_invalid_refresh():
    response = Response()
    refresh = app.refresh('invalid token', response)
    assert response.status_code == 400
    assert not refresh.get('access_token')

def test_expired_token():
    response = Response()
    user = app.register('user6@gmail.com', 'Teste123!', response)
    user = db.db(db.db.user.email=='user6@gmail.com').select().first()
    expired_token = auth.token(user, -3600)
    db.db.refresh_token.insert(user=user, token=expired_token)
    response = Response()
    refresh = app.refresh(expired_token, response)
    assert response.status_code == 400
    assert not refresh.get('access_token')

def test_logout():
    response = Response()
    user = app.register('user4@gmail.com', 'Teste123!', response)
    login = app.login('user4@gmail.com', 'Teste123!', response)
    refresh = app.refresh(login.get('refresh_token'), response)
    assert response.status_code == 200
    assert refresh.get('access_token')
    app.logout(login.get('refresh_token'), response)
    response = Response()
    refresh = app.refresh(login.get('refresh_token'), response)
    assert response.status_code == 400
    assert not refresh.get('access_token')

def test_me():
    response = Response()
    user = app.register('user5@gmail.com', 'Teste123!', response)
    login = app.login('user5@gmail.com', 'Teste123!', response)
    me = app.me(login.get('access_token'), response)
    assert me['email'] == 'user5@gmail.com'
    me = app.me('invalid_token', response)
    assert not me.get('email')
    assert response.status_code == 400

