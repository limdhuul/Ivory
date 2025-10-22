# 🔐 OpenID Connect Authentication & Authorization Workflows

This table summarizes the key OpenID Connect workflows, including their purpose, client types, token handling, and security considerations.

| 🔄 Workflow Name           | 📝 Description / Context                                                                 | 👤 Client Type           | 🔐 Token Delivery Method         | 🔒 Security Notes                                                                 |
|---------------------------|------------------------------------------------------------------------------------------|--------------------------|----------------------------------|----------------------------------------------------------------------------------|
| Authorization Code Flow   | Most secure flow; uses front-channel for auth and back-channel for token exchange       | Confidential & Public    | Code via redirect → token via POST | Recommended for all apps; supports PKCE; refresh tokens supported               |
| Implicit Flow             | Tokens returned directly in redirect URI; no back-channel                               | Public (e.g., SPAs)      | ID/Access token via redirect URI | Deprecated due to security risks; no refresh tokens; use Authorization Code + PKCE instead |
| Hybrid Flow               | Combines Authorization Code and Implicit flows; tokens via both front and back channels | Confidential & Public    | Code + ID token via redirect     | More complex; used when immediate ID token is needed along with code            |
| Client Credentials Flow   | Used for machine-to-machine (M2M) communication; no user involved                        | Confidential              | Access token via POST            | No ID token; not strictly OpenID Connect; part of OAuth 2.0                     |
| Device Authorization Flow | Used for input-constrained devices (e.g., smart TVs); user authenticates on separate device | Public or Confidential   | Polling for token after user auth | Requires user code and verification URI; supports PKCE                          |
| Refresh Token Flow        | Used to obtain new access tokens without re-authenticating                              | Confidential & Public    | Refresh token via POST           | Requires secure storage; only issued in Authorization Code Flow                |
| Resource Owner Password Credentials Flow | User provides username/password directly to client (discouraged)           | Confidential              | Access token via POST            | Deprecated for OpenID Connect; insecure unless client is highly trusted        |
