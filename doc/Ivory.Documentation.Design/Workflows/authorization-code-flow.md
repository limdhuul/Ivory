# 🔐 OpenID Connect — Authorization Code Flow Endpoints

| 🌐 Endpoint                  | 📎 URL Schema                                      | 📝 Description                                                                 | 📥 Parameters                                                                                          | 📤 Method | 🔒 Auth Required |
|-----------------------------|----------------------------------------------------|--------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------|-----------|------------------|
| Authorization Endpoint      | `/authorize`                                       | Initiates user authentication and returns authorization code                   | `response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `code_challenge`, `code_challenge_method` | `GET`     | No               |
| Token Endpoint              | `/token`                                           | Exchanges authorization code for tokens                                        | `grant_type`, `code`, `redirect_uri`, `client_id`, `client_secret`, `code_verifier`                    | `POST`    | Yes              |
| UserInfo Endpoint           | `/userinfo`                                        | Returns user claims using access token                                         | `Authorization: Bearer <access_token>`                                                                 | `GET`/`POST` | Yes            |
| Revocation Endpoint         | `/revoke`                                          | Revokes access or refresh tokens                                               | `token`, `token_type_hint`, `client_id`, `client_secret`                                               | `POST`    | Yes              |
| Introspection Endpoint      | `/introspect`                                      | Validates and inspects token metadata                                          | `token`, `client_id`, `client_secret`                                                                  | `POST`    | Yes              |
| Discovery Endpoint          | `/.well-known/openid-configuration`                | Provides metadata about the identity provider                                 | None                                                                                                   | `GET`     | No               |
| JWKS Endpoint               | `/jwks` or as defined in discovery document        | Publishes public keys for verifying ID token signatures                        | None                                                                                                   | `GET`     | No               |


# 🔐 OpenID Connect — Authorization Code Flow Endpoint Samples

This document provides sample requests and responses for each endpoint used in the Authorization Code Flow, including PKCE support and token handling.

---

## 1. Authorization Endpoint (`/authorize`)

**Method**: `GET`

**Sample Request**:

```
GET /authorize?
  response_type=code&
  client_id=client123&
  redirect_uri=https://client.example.com/callback&
  scope=openid profile email&
  state=xyzABC123&
  code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&
  code_challenge_method=S256
```

---

## 2. Token Endpoint (`/token`)

**Method**: `POST`

**Sample Request (x-www-form-urlencoded)**:

```
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&
code=SplxlOBeZQQYbYS6WxSbIA&
redirect_uri=https://client.example.com/callback&
client_id=client123&
client_secret=secret456&
code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
```

**Sample Response**:

```json
{
  "access_token": "eyJz93a...k4laUWw",
  "id_token": "eyJ0XAi...NiJ9.eyJ1c2VyX2lkIjoiMTIzNDUifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "8xLOxBtZp8"
}
```

---

## 3. UserInfo Endpoint (`/userinfo`)

**Method**: `GET` or `POST`

**Sample Request**:

```
GET /userinfo
Authorization: Bearer eyJz93a...k4laUWw
```

**Sample Response**:

```json
{
  "sub": "1234567890",
  "name": "Jane Doe",
  "email": "jane.doe@example.com",
  "email_verified": true,
  "preferred_username": "janed"
}
```

---

## 4. Revocation Endpoint (`/revoke`)

**Method**: `POST`

**Sample Request**:

```
POST /revoke
Content-Type: application/x-www-form-urlencoded

token=8xLOxBtZp8&
token_type_hint=refresh_token&
client_id=client123&
client_secret=secret456
```

**Sample Response**:

```
HTTP/1.1 200 OK
```

*(Empty body if successful)*

---

## 5. Introspection Endpoint (`/introspect`)

**Method**: `POST`

**Sample Request**:

```
POST /introspect
Content-Type: application/x-www-form-urlencoded

token=eyJz93a...k4laUWw&
client_id=client123&
client_secret=secret456
```

**Sample Response**:

```json
{
  "active": true,
  "scope": "openid profile email",
  "client_id": "client123",
  "username": "janed",
  "token_type": "access_token",
  "exp": 1620075600,
  "iat": 1620072000,
  "sub": "1234567890"
}
```

---

## 6. Discovery Endpoint (`/.well-known/openid-configuration`)

**Method**: `GET`

**Sample Request**:

```
GET /.well-known/openid-configuration
```

**Sample Response**:

```json
{
  "issuer": "https://identity.example.com",
  "authorization_endpoint": "https://identity.example.com/authorize",
  "token_endpoint": "https://identity.example.com/token",
  "userinfo_endpoint": "https://identity.example.com/userinfo",
  "jwks_uri": "https://identity.example.com/jwks",
  "response_types_supported": ["code", "id_token", "token id_token"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["RS256"]
}
```

---

## 7. JWKS Endpoint (`/jwks`)

**Method**: `GET`

**Sample Request**:

```
GET /jwks
```

**Sample Response**:

```json
{
  "keys": [
    {
      "kty": "RSA",
      "kid": "abc123",
      "use": "sig",
      "alg": "RS256",
      "n": "0vx7agoebGcQSuuPiLJXZptN...",
      "e": "AQAB"
    }
  ]
}
```
