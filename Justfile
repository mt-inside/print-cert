set dotenv-load

default:
	@just --list --unsorted --color=always

REPO := "print-cert"
CMD := "print-cert"
DH_USER := "mtinside"
GH_USER := "mt-inside"
DH_REPO := "docker.io/" + DH_USER + "/" + CMD
GH_REPO := "ghcr.io/" + GH_USER + "/" + CMD
TAG := if env_var_or_default("SHELL", "false") == "true" { `git describe --tags --always --abbrev`+"-shell" } else { `git describe --tags --always --abbrev` }
TAGD := if env_var_or_default("SHELL", "false") == "true" { `git describe --tags --always --abbrev --dirty --broken`+"-shell" } else { `git describe --tags --always --abbrev --dirty --broken` }
CGR_ARCHS := "aarch64,amd64" # "x86,armv7"
LD_COMMON := "-ldflags \"-X 'github.com/mt-inside/" + REPO + "/internal/build.Version=" + TAGD + "'\""
LD_RELEASE := "-ldflags \"-X 'github.com/mt-inside/" + REPO + "/internal/build.Version=" + TAGD + "' -w -s\""
LD_STATIC := "-ldflags \"-X 'github.com/mt-inside/" + REPO + "/internal/build.Version=" + TAGD + "' -linkmode external -extldflags '-static'\""
MELANGE := "melange"
APKO    := "apko"
PKI     := "../http-log/pki/out" # generate with `just pki` in http-log
# Which of the generated PKIs to use; override eg `just TLS_ALGO=mldsa65 JWT_ALG=ml-dsa-65 <recipe>`
TLS_ALGO := "mixed" # rsa, ecdsa-p384, ed25519, mldsa65, mixed (rsa root, ecdsa-p384 intermediate, mldsa65 leaf)
JWT_ALG  := "rs256"      # rs256, es384, eddsa, ml-dsa-65
PKI_TLS  := PKI + "/tls/" + TLS_ALGO
PKI_JWT  := PKI + "/jwt/" + JWT_ALG
PORT     := "10345"
APKO_CFG := if env_var_or_default("SHELL", "false") == "true" { "apko-shell.yaml" } else { "apko.yaml" }

tools-install:
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
	go install golang.org/x/vuln/cmd/govulncheck@latest
	go install golang.org/x/exp/cmd/...@latest
	go install github.com/kisielk/godepgraph@latest
	go install golang.org/x/tools/cmd/stringer@latest

generate:
	go generate ./...

lint: generate
	go fix ./...
	golangci-lint fmt
	golangci-lint run ./...

vuln:
	govulncheck ./...

test: lint
	go test ./... -race -covermode=atomic -coverprofile=coverage.out

render-mod-graph:
	go mod graph | modgraphviz | dot -Tpng -o mod_graph.png

render-pkg-graph:
	godepgraph -s -onlyprefixes github.com/mt-inside ./cmd/{{CMD}} | dot -Tpng -o pkg_graph.png

build-dev: test
	CGO_ENABLED=0 go build {{LD_COMMON}} ./cmd/{{CMD}}

# Don't lint/test, because it doesn't work in various CI envs
build-ci *ARGS:
	# Ideally we'd use CGO, because the libc/nsswitch-based name resolution is probably very useful for some people.
	# However, it's very difficult to cross-compile, and would ideally be statically-linked, for which instructions vary on mac etc.
	CGO_ENABLED=0 go build {{LD_RELEASE}} -v {{ARGS}} ./cmd/{{CMD}}

install: test
	CGO_ENABLED=0 go install {{LD_COMMON}} ./cmd/{{CMD}}
	CGO_ENABLED=0 go install {{LD_COMMON}} ./cmd/local-cert

package: test
	# if there's >1 package in this directory, apko seems to pick the _oldest_ without fail
	rm -rf ./packages/
	{{MELANGE}} bump melange.yaml {{TAGD}}
	{{MELANGE}} keygen
	{{MELANGE}} build --arch {{CGR_ARCHS}} --signing-key melange.rsa melange.yaml

image-local:
	{{APKO}} build --keyring-append melange.rsa.pub --arch {{CGR_ARCHS}} {{APKO_CFG}} {{GH_REPO}}:{{TAG}} {{CMD}}.tar
	docker load < {{CMD}}.tar
image-publish:
	{{APKO}} login docker.io -u {{DH_USER}} --password "${DH_TOKEN}"
	{{APKO}} login ghcr.io   -u {{GH_USER}} --password "${GH_TOKEN}"
	{{APKO}} publish --keyring-append melange.rsa.pub --arch {{CGR_ARCHS}} {{APKO_CFG}} {{GH_REPO}}:{{TAG}} {{DH_REPO}}:{{TAG}}
cosign-sign:
	# Experimental includes pushing the signature to a Rekor transparency log, default: rekor.sigstore.dev
	COSIGN_EXPERIMENTAL=1 cosign sign {{DH_REPO}}:{{TAG}}
	COSIGN_EXPERIMENTAL=1 cosign sign {{GH_REPO}}:{{TAG}}

image-ls:
	hub-tool tag ls --platforms {{GH_REPO}}
image-inspect:
	docker buildx imagetools inspect {{GH_REPO}}:{{TAG}}
sbom-show:
	docker sbom {{GH_REPO}}:{{TAG}}
vulns:
	docker scout cves {{GH_REPO}}:{{TAG}}
snyk:
	snyk test .
	snyk container test {{GH_REPO}}:{{TAG}}
cosign-verify:
	COSIGN_EXPERIMENTAL=1 cosign verify {{GH_REPO}}:{{TAG}} | jq .

clean:
	rm -f coverage.out
	rm -f mod_graph.png pkg_graph.png
	rm -f sbom-*
	rm -rf packages/
	rm -f {{CMD}}.tar
	rm -f {{CMD}}
	rm -f melange.rsa*

print-cert *ARGS: test
	go run {{LD_COMMON}} ./cmd/{{CMD}} {{ARGS}} localhost:{{PORT}}

print-cert-mtls-jwt *ARGS: test
	go run {{LD_COMMON}} ./cmd/{{CMD}} -k={{PKI_TLS}}/client-key.pem -c={{PKI_TLS}}/client-cert-bundle.pem -C={{PKI_TLS}}/server-ca-cert.pem --auth-bearer {{PKI_JWT}}/valid.jwt --auth-bearer-key {{PKI_JWT}}/public.pem --sni example.com -T -B {{ARGS}} localhost:{{PORT}}

curl-mtls-jwt-body *ARGS: test
	# TODO: ability to send request body
	curlie --key {{PKI_TLS}}/client-key.pem --cert {{PKI_TLS}}/client-cert-bundle.pem --cacert {{PKI_TLS}}/server-ca-cert.pem --oauth2-bearer "$(cat {{PKI_JWT}}/valid.jwt)" https://example.com --connect-to example.com:443:localhost:{{PORT}} --data-binary @test/body.txt
curl-mtls-self-sign-jwt-body *ARGS: test
	# TODO: ability to send request body
	curlie --key {{PKI_TLS}}/client-key.pem --cert {{PKI_TLS}}/client-cert-bundle.pem --insecure --oauth2-bearer "$(cat {{PKI_JWT}}/valid.jwt)" https://example.com --connect-to example.com:443:localhost:{{PORT}} --data-binary @test/body.txt


compare *ARGS: test
	go run {{LD_COMMON}} ./cmd/compare {{ARGS}} localhost:{{PORT}} 127.0.0.1:8443

nginx-build:
	docker build -t nginx-mutual nginx

nginx-run:
	docker run -v "$(cd {{PKI_TLS}} && pwd)":/etc/ssl:ro -p 8443:443 nginx-mutual
