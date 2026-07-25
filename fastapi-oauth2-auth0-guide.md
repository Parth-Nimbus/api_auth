# Adding OAuth2 Authentication to a FastAPI + PostgreSQL CRUD App (with Auth0)

This guide walks through adding authentication/authorization to a simple FastAPI + PostgreSQL CRUD app (like `apiproject` on GitHub) using **Auth0** as the OAuth2/OIDC provider. It assumes no prior IAM/OAuth experience.

## Contents

- [The mental model](#the-mental-model)
- [Step 1 — Create a free Auth0 account and "API"](#step-1--create-a-free-auth0-account-and-api)
- [Step 2 — Add the dependencies](#step-2--add-the-dependencies)
- [Step 3 — Add environment variables](#step-3--add-environment-variables)
- [Step 4 — Write the token verification dependency](#step-4--write-the-token-verification-dependency)
- [Step 5 — Protect your routes](#step-5--protect-your-routes)
- [Step 6 — Get a token and test](#step-6--get-a-token-and-test)
- [Step 7 — Role-based authorization](#step-7--role-based-authorization)
- [A note on alternatives](#a-note-on-alternatives)

## The mental model

- **Authorization server** = Auth0. It's the only thing that ever sees a password.
- **Resource server** = your FastAPI app. It never talks to Auth0 directly for verification — it just checks a token's cryptographic signature using Auth0's published public keys (the JWKS endpoint), which is fast and needs no network call per-request after the keys are cached.
- **Access token** = a JWT that Auth0 issues after login. Your FastAPI code decodes it, checks the signature, issuer, audience, and expiry, then trusts the claims inside (like the user's ID and roles).

**Flow:**
1. Client app redirects the user to Auth0 login.
2. Auth0 authenticates the user and issues a JWT.
3. Client app stores the access token.
4. FastAPI API receives a request with that token as a Bearer header.
5. FastAPI verifies the token's signature using Auth0's public keys (JWKS) — no call back to Auth0 needed per request.

## Step 1 — Create a free Auth0 account and "API"

1. Sign up at [auth0.com](https://auth0.com) (free tier is plenty for this).
2. In the dashboard, go to **Applications → APIs → Create API**.
   - Name: `apiproject-api`
   - Identifier: `https://apiproject.api` (just a unique string, doesn't need to be a real URL — this becomes the `audience`)
   - Signing algorithm: RS256 (default, keep it)
3. Go to **Applications → Applications → Create Application**.
   - Name: `apiproject-client`
   - Type: choose **Regular Web Application** if you'll test via browser login, or **Machine to Machine** if you just want to test the API directly with Postman/curl (simpler to start with — pick this one).
   - If Machine to Machine, authorize it against the API you just created.

You'll need the **Domain** (like `dev-xyz123.us.auth0.com`) and the API's **Identifier** (audience) from the dashboard for the steps below.

## Step 2 — Add the dependencies

```
pip install python-jose[cryptography] requests
```

Add these to `requirements.txt`.

## Step 3 — Add environment variables

Add to your `.env` / `docker-compose.yml` environment section:

```yaml
AUTH0_DOMAIN=dev-xyz123.us.auth0.com
AUTH0_API_AUDIENCE=https://apiproject.api
AUTH0_ALGORITHMS=RS256
```

## Step 4 — Write the token verification dependency

Create `app/auth.py` (adjust the import path to match your actual `app` package structure):

```python
import os
from jose import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import requests

AUTH0_DOMAIN = os.environ["AUTH0_DOMAIN"]
API_AUDIENCE = os.environ["AUTH0_API_AUDIENCE"]
ALGORITHMS = ["RS256"]

security = HTTPBearer()

_jwks_cache = None

def get_jwks():
    global _jwks_cache
    if _jwks_cache is None:
        resp = requests.get(f"https://{AUTH0_DOMAIN}/.well-known/jwks.json")
        resp.raise_for_status()
        _jwks_cache = resp.json()
    return _jwks_cache

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        unverified_header = jwt.get_unverified_header(token)
    except jwt.JWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token header")

    jwks = get_jwks()
    rsa_key = {}
    for key in jwks["keys"]:
        if key["kid"] == unverified_header["kid"]:
            rsa_key = {
                "kty": key["kty"], "kid": key["kid"], "use": key["use"],
                "n": key["n"], "e": key["e"],
            }
    if not rsa_key:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unable to find matching key")

    try:
        payload = jwt.decode(
            token,
            rsa_key,
            algorithms=ALGORITHMS,
            audience=API_AUDIENCE,
            issuer=f"https://{AUTH0_DOMAIN}/",
        )
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Token expired")
    except jwt.JWTClaimsError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid claims")
    except Exception:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unable to parse token")
```

## Step 5 — Protect your routes

Wherever your `/items` routes are defined (likely `app/main.py` or a router file), add the dependency:

```python
from app.auth import verify_token

@app.get("/items")
def get_items(payload: dict = Depends(verify_token)):
    ...

@app.post("/items")
def create_item(item: ItemSchema, payload: dict = Depends(verify_token)):
    ...
```

Do this for every route you want protected. Leave off `Depends(verify_token)` for routes you want to keep public (e.g. a health check).

## Step 6 — Get a token and test

If you set up a Machine-to-Machine application, get a test token via curl:

```bash
curl --request POST \
  --url https://dev-xyz123.us.auth0.com/oauth/token \
  --header 'content-type: application/json' \
  --data '{
    "client_id":"YOUR_CLIENT_ID",
    "client_secret":"YOUR_CLIENT_SECRET",
    "audience":"https://apiproject.api",
    "grant_type":"client_credentials"
  }'
```

That returns an `access_token`. Use it in Postman/curl:

```bash
curl http://localhost:8000/items \
  -H "Authorization: Bearer <the access_token>"
```

Without the header, you should get a 401. With a valid token, the request goes through.

## Step 7 — Role-based authorization

Three roles, three levels of access:

- **admin** — all operations (read, create, update, delete)
- **read-write** — read, create, and update (no delete)
- **read** — read-only

The cleanest way to do this is with Auth0's built-in RBAC (role-based access control) feature. It attaches a `permissions` array directly to the access token, so your API doesn't need any custom code to fetch role data — it just reads the claim that's already on the verified token.

### 7.1 — Enable RBAC on your API

1. Auth0 dashboard → **Applications → APIs → apiproject-api → Settings**.
2. Turn on **Enable RBAC**.
3. Turn on **Add Permissions in the Access Token**.
4. Save.

### 7.2 — Define permissions on the API

Still on `apiproject-api`, go to the **Permissions** tab and add:

| Permission | Description |
|---|---|
| `read:items` | Read items |
| `create:items` | Create new items |
| `update:items` | Update existing items |
| `delete:items` | Delete items |

### 7.3 — Create the three roles

Go to **User Management → Roles → Create Role**:

- **admin** — under its **Permissions** tab, add `read:items`, `create:items`, `update:items`, and `delete:items`.
- **read-write** — under its **Permissions** tab, add `read:items`, `create:items`, and `update:items`.
- **read** — under its **Permissions** tab, add `read:items` only.

### 7.4 — Assign roles to users

**User Management → Users → (pick a user) → Roles tab → Assign Role.** Assign `admin`, `read-write`, or `read` as appropriate. (This step only applies to real users logging in through a Regular Web Application/Authorization Code flow — a Machine-to-Machine application doesn't have "users," it gets scopes/permissions assigned directly to the application instead. If you're still testing with an M2M app, authorize it against the API with the specific permissions you want to test, under **Applications → APIs → apiproject-api → Machine to Machine Applications**.)

Once this is set up, any access token issued for that user (or M2M app) will include a claim like:

```json
{
  "permissions": ["read:items", "create:items", "update:items"]
}
```

### 7.5 — Check permissions in FastAPI

Add this to `app/auth.py`, below `verify_token`:

```python
def require_permission(permission: str):
    def check(payload: dict = Depends(verify_token)):
        permissions = payload.get("permissions", [])
        if permission not in permissions:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                f"Missing required permission: {permission}",
            )
        return payload
    return check
```

`require_permission(...)` is a "dependency factory" — calling it with a permission string returns a dependency function FastAPI can inject, so you can reuse it with a different permission per route.

### 7.6 — Apply it to your routes

```python
from app.auth import verify_token, require_permission

@app.get("/items")
def get_items(payload: dict = Depends(require_permission("read:items"))):
    ...

@app.post("/items")
def create_item(item: ItemSchema, payload: dict = Depends(require_permission("create:items"))):
    ...

@app.put("/items/{id}")
def update_item(id: int, item: ItemSchema, payload: dict = Depends(require_permission("update:items"))):
    ...

@app.delete("/items/{id}")
def delete_item(id: int, payload: dict = Depends(require_permission("delete:items"))):
    # only admin has delete:items
    ...
```

A `read` user can only hit `GET /items` — `POST`, `PUT`, and `DELETE` all return `403 Forbidden` for them. A `read-write` user succeeds on `GET`, `POST`, and `PUT`, but gets `403` on `DELETE`. An `admin` user succeeds on every route.

Note: `verify_token` is still imported and used internally — `require_permission` builds on top of it (see 7.5), so any route can also fall back to plain `Depends(verify_token)` if you ever want "just needs to be logged in, no specific permission" behavior.

### 7.7 — Testing the three roles

If you're testing with M2M applications, create three M2M apps authorized against `apiproject-api` with different permission sets to stand in for the three roles:

- **admin** app — authorize all four permissions (`read:items`, `create:items`, `update:items`, `delete:items`).
- **read-write** app — authorize `read:items`, `create:items`, `update:items` (no `delete:items`).
- **read** app — authorize `read:items` only.

Fetch a token from each the same way as Step 6, and confirm:

- The `admin` token succeeds on `GET`, `POST`, `PUT`, and `DELETE`.
- The `read-write` token succeeds on `GET`, `POST`, `PUT`, and gets a 403 on `DELETE`.
- The `read` token succeeds on `GET` only, and gets a 403 on `POST`, `PUT`, and `DELETE`.

## A note on alternatives

- **Auth0** — what this guide walks through. Best docs, easiest for a beginner, generous free tier.
- **AWS Cognito** — makes sense if you're already deploying on AWS (e.g. ECS/RDS instead of docker-compose locally); more IAM concepts to learn upfront, more powerful for scaling to real AWS-native apps.
- **Okta** / **Azure AD B2C** — similar to Auth0, more enterprise-flavored setup.

For a learning project like this, Auth0 has the gentlest learning curve for someone new to IAM/OAuth concepts.

