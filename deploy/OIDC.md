# Argus OIDC integration

Argus uses the existing Keycloak realm at `https://sso.tri.local/realms/tri`.
Daily administrators use OIDC; the local `admin` account remains the
emergency/global administrator.

## Client and role

- Client ID: `sec`
- Redirect URI (exact):
  `https://sec.tri.local/api/v1/auth/oidc/callback`
- Web origin: `https://sec.tri.local`
- Flow: authorization code + PKCE S256
- Confidential client with a random secret stored only in the service
  environment files on 101 and 110
- Realm role: `sec:admin`
- Flat token claim: `roles`

The role is mapped to the independent `Group_ArgusAdmins` group. It is
deliberately not mapped to `Group_Roots`, so administrative rights in other
applications do not automatically grant Argus administration.

`ARGUS_OIDC_ADMIN_USERS` is an optional comma-separated list of named domain
accounts that may also enter Argus without the `sec:admin` role claim. Match is
case-insensitive and applies only after the IdP signed identity token has been
verified by Argus. The deployed control node currently grants named access to
`panhongyang`, `wangxinyao`, and `traceuser`; group-based `sec:admin`
authorization remains unchanged. After changing this environment value,
restart `argus-server`.

The deployed identity configuration on `trivm101` is maintained by
`/home/linyiyao/projects/oidc-work/deploy/scripts/configure.py`. The Argus
configuration adds client `sec`, creates role `sec:admin`, maps it to
`Group_ArgusAdmins`, and emits the flat `roles` claim.

## Control-node environment

The `argus-server` environment file on 110 contains:

```text
ARGUS_OIDC_ENABLED=true
ARGUS_OIDC_ISSUER=https://sso.tri.local/realms/tri
ARGUS_OIDC_CLIENT_ID=sec
ARGUS_OIDC_CLIENT_SECRET=<secret>
ARGUS_OIDC_REDIRECT_URL=https://sec.tri.local/api/v1/auth/oidc/callback
```

Secrets are not stored in Git or in the browser. The UI only receives the
OIDC status and links to `/api/v1/auth/oidc/login`.

## Verification

An isolated temporary Keycloak user was created, assigned `sec:admin`,
authenticated through authorization code + PKCE against `sec.tri.local`,
received an Argus signed session, and successfully called `/api/v1/me`. The
temporary user was then deleted. `linyiyao` is a member of
`Group_ArgusAdmins` and inherits `sec:admin`.
