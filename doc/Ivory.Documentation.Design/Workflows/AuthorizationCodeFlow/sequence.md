# 🔐 OpenID Connect — Authorization Code Flow Sequence

This document outlines the step-by-step sequence of the Authorization Code Flow, including PKCE support and token handling.

---

## 🔄 Sequence Summary

### 1. Client Initiates Authentication

- Redirects user to the identity provider’s `/authorize` endpoint.
- Includes parameters:
  - `response_type=code`
  - `client_id`
  - `redirect_uri`
  - `scope`
  - `state`
  - `code_challenge` (for PKCE)
  - `code_challenge_method` (e.g., `S256`)

---

### 2. User Authenticates

- User logs in and consents to requested scopes.
- Identity provider redirects back to `redirect_uri` with an **authorization code**.

---

### 3. Client Exchanges Code for Tokens

- Sends `POST` request to `/token` endpoint with:
  - `grant_type=authorization_code`
  - `code`
  - `redirect_uri`
  - `client_id`
  - `client_secret` (if confidential client)
  - `code_verifier` (for PKCE)
- Receives:
  - `access_token`
  - `id_token`
  - `refresh_token` (optional)

---

### 4. Client Uses Access Token

- Sends access token in API requests to resource servers.
- Resource server validates token via introspection or JWT signature.

---

### 5. Client Retrieves User Info (Optional)

- Sends request to `/userinfo` endpoint with access token.
- Receives user claims (e.g., name, email, preferred_username).

---

### 6. Token Refresh (Optional)

- Sends `POST` request to `/token` with:
  - `grant_type=refresh_token`
  - `refresh_token`
  - `client_id` and `client_secret`
- Receives new `access_token` and optionally new `id_token`.

---
