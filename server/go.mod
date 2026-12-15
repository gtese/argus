module github.com/gtese/argus/server

go 1.24.0

require (
	github.com/coreos/go-oidc/v3 v3.17.0
	github.com/gtese/argus/contracts v0.0.0
	github.com/jackc/pgx/v5 v5.7.6
	golang.org/x/crypto v0.40.0
	golang.org/x/oauth2 v0.33.0
)

require (
	github.com/go-jose/go-jose/v4 v4.1.8 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	github.com/klauspost/compress v1.18.0 // indirect
	golang.org/x/sync v0.16.0 // indirect
	golang.org/x/sys v0.34.0 // indirect
	golang.org/x/text v0.27.0 // indirect
)

replace github.com/gtese/argus/contracts => ../contracts
