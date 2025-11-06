# 🔐 Supported Grant Types at `/token` Endpoint

The `/token` endpoint in OpenID Connect and OAuth 2.0 supports multiple grant types for different authentication scenarios.

| 🏷️ Grant Type                                      | 🎯 Purpose                                               | 📌 Typical Use Case                          |
|----------------------------------------------------|----------------------------------------------------------|---------------------------------------------|
| `authorization_code`                               | Exchanges an authorization code for tokens               | Standard web login flow                     |
| `refresh_token`                                    | Exchanges a refresh token for new access/ID tokens       | Silent re-authentication / session renewal  |
| `client_credentials`                               | Issues tokens for machine-to-machine access              | Service-to-service APIs                     |
| `password` *(deprecated)*                          | Issues tokens using username/password directly           | Legacy apps (not recommended)               |
| `urn:ietf:params:oauth:grant-type:device_code`     | Issues tokens for device flow authentication             | Smart TVs, CLI tools                        |
| `urn:ietf:params:oauth:grant-type:jwt-bearer`      | Issues tokens based on a signed JWT assertion            | Federated identity, service accounts        |

---

## 🧠 Notes

- Each grant type has its own required parameters and security model.
- The `password` grant is deprecated due to security risks and should be avoided in new implementations.
- The `device_code` and `jwt-bearer` grants are useful for non-interactive or federated scenarios.


# 🔐 Required Parameters by Grant Type — `/token` Endpoint

| 🏷️ Grant Type                                      | 📥 Required Parameters                                                                                          |
|----------------------------------------------------|---------------------------------------------------------------------------------------------------------------|
| `authorization_code`                               | `grant_type`, `code`, `redirect_uri`, `client_id`, `client_secret` *(if confidential)*, `code_verifier` *(if PKCE)* |
| `refresh_token`                                    | `grant_type`, `refresh_token`, `client_id`, `client_secret` *(if confidential)*                               |
| `client_credentials`                               | `grant_type`, `client_id`, `client_secret`, `scope` *(optional but recommended)*                              |
| `password` *(deprecated)*                          | `grant_type`, `username`, `password`, `client_id`, `client_secret`, `scope` *(optional)*                      |
| `urn:ietf:params:oauth:grant-type:device_code`     | `grant_type`, `device_code`, `client_id`                                                                       |
| `urn:ietf:params:oauth:grant-type:jwt-bearer`      | `grant_type`, `assertion`, `client_id`, `client_secret`, `scope` *(optional)*                                 |

---

## 🧠 Notes

- `client_secret` is required for confidential clients (e.g., web apps with secure backends).
- `code_verifier` is required if PKCE was used during the authorization request.
- `scope` is often optional at the token stage but may be required depending on provider behavior.
- The `password` grant is deprecated and should be avoided in new implementations.

