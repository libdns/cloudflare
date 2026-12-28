module github.com/libdns/cloudflare/libdnstest

go 1.23

require (
	github.com/libdns/cloudflare v1.1.0
	github.com/libdns/libdns v1.1.0
)

require (
	golang.org/x/net v0.33.0 // indirect
	golang.org/x/text v0.21.0 // indirect
)

replace (
	github.com/libdns/cloudflare => ../
	github.com/libdns/libdns => github.com/libdns/libdns v1.2.0-alpha.1.0.20250913035451-da352cac42d0
)
