# OpenID Connect Token Endpoint: Authorization Code Grant Flow


## Request and Response Structure for Authorization Code Exchange


### 📨 Token Endpoint Request (Client → Server)

**HTTP Method:** `POST`  
**Content-Type:** `application/x-www-form-urlencoded`

**Required fields:**

| Field             | Description                                                                 |
|------------------|-----------------------------------------------------------------------------|
| `grant_type`      | Must be `authorization_code`                                                |
| `code`            | The authorization code received from the authorization endpoint            |
| `redirect_uri`    | Must match the redirect URI used in the authorization request              |
| `client_id`       | The client identifier (required for public clients or PKCE)                |
| `client_secret`   | Required for confidential clients (not used with PKCE)                     |
| `code_verifier`   | Required if PKCE was used during authorization request                     |


### 📦 Token Endpoint Response (Server → Client)

**Content-Type:** `application/json`

**Typical fields in the response:**

| Field             | Description                                                                 |
|------------------|-----------------------------------------------------------------------------|
| `access_token`    | The OAuth 2.0 access token                                                  |
| `token_type`      | Usually `Bearer`                                                            |
| `expires_in`      | Lifetime of the access token in seconds                                    |
| `refresh_token`   | Optional; used to obtain new access tokens                                 |
| `id_token`        | The OpenID Connect ID token (JWT) containing user identity claims          |
| `scope`           | Optional; scopes granted by the authorization server                       |


🔐 Notes on PKCE and Security
PKCE (Proof Key for Code Exchange) is recommended for public clients (e.g., mobile apps) and requires code_verifier in the token request.

The id_token is a signed JWT that includes claims like sub, iss, aud, exp, and optionally nonce.


## ✅ Required Conditions for Authorization Code Exchange


| Condition | Description |
|----------|-------------|
| **Valid authorization code** | The `code` must be issued by a prior successful authorization request. |
| **Unexpired code** | The authorization code must not be expired or already used. |
| **Matching `client_id`** | The `client_id` in the token request must match the one used during authorization. |
| **Matching `redirect_uri`** | If `redirect_uri` was included in the authorization request, it must be included and match exactly in the token request. |
| **Valid client authentication** | Confidential clients must authenticate using `client_secret`, while public clients must use PKCE (`code_verifier`). |
| **Matching `code_verifier`** | If PKCE was used, the `code_verifier` must match the `code_challenge` from the authorization request. |
| **Correct grant type** | The `grant_type` must be `authorization_code`. |
| **Authorization code not reused** | The code must be used only once. Replay attempts must be rejected. |
