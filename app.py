from fastapi import FastAPI, Response
from .services import auth


app = FastAPI()


@app.post('/api/register')
def register(email: str, password: str, response: Response):
    if len(password) < 8:
        response.status_code = 400
        return {
            "id": None,
            "errors": {
                "password": "Password should be at least 8 characters",
            }
        }
    user = auth.new_user(email, password)
    if not user.get('id'):
        response.status_code = 400
    return user


@app.post('/api/login')
def login(email: str, password: str, response: Response):
    login = auth.login(email, password)
    if login:
        return login
    response.status_code = 400
    return {
        "error": "Invalid login."
    }

@app.post('/api/refresh')
def refresh(refresh_token: str, response: Response):
    new_token = auth.refresh(refresh_token)
    if not new_token:
        response.status_code = 400
        return {
            "error": "Invalid refresh token.",
        }
    return {"access_token": new_token}


@app.post('/api/logout')
def logout(refresh_token: str, response: Response):
    return auth.logout(refresh_token)


@app.post('/api/me')
def me(access_token: str, response: Response):
    data = auth.validate_token(access_token)
    if not auth.validate_token(access_token):
        response.status_code = 400
        return {
            'error': 'Invalid token!'
        }
    return data
