# Gateway of Aerish WAF for Kubernetes: the engine and the ingress controller in one image.
# The two run as two containers of one pod.
#   docker build -t aerish/waf-gateway:local -f deployment/kubernetes/Dockerfile deployment
FROM --platform=$BUILDPLATFORM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src/engine
COPY dev/coraza/go.mod dev/coraza/go.sum ./
RUN go mod download
WORKDIR /src/controller
COPY kubernetes/controller/go.mod kubernetes/controller/go.sum ./
RUN go mod download
COPY dev/coraza/*.go /src/engine/
COPY dev/coraza/crs /src/engine/crs
COPY kubernetes/controller/*.go ./
ARG TARGETARCH
# The number that both programs show. Empty: a build of your own.
ARG VERSION
ENV CGO_ENABLED=0 GOOS=linux
RUN flags="-s -w${VERSION:+ -X main.version=$VERSION}" \
 && cd /src/engine && GOARCH=$TARGETARCH go build -trimpath -ldflags="$flags" -o /out/coraza-waf . \
 && cd /src/controller && GOARCH=$TARGETARCH go build -trimpath -ldflags="$flags" -o /out/ingress-controller .
COPY dev/coraza/licences.sh /src/
RUN cd /src/engine && ../licences.sh /out/licenses /out/coraza-waf && cp crs/rules/LICENSE /out/licenses/owasp-crs.txt \
 && cd /src/controller && ../licences.sh /out/licenses /out/ingress-controller \
 && printf '%s\n' 'The licence texts of what is inside the program, by module and version.' \
      'The packages of Debian: /usr/share/doc/*/copyright and /usr/share/common-licenses.' > /out/licenses/README.txt

# publish-images.sh and the release put LICENSE and the texts that cannot be found inside the image here
# (--build-context notices=FOLDER). Without that the stage is empty.
FROM scratch AS notices

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/coraza-waf /out/ingress-controller /
COPY local/waf/*.conf /etc/aerish/rules/
# Country ranges for installations without a Console.
COPY local/console/data/ip-country-ipv4.csv.gz local/console/data/ip-country-ipv6.csv.gz /etc/aerish/seed/geo/
COPY --from=build /out/licenses /licenses
COPY local/console/data/ATTRIBUTION.txt /licenses/ip-country.txt
COPY --from=notices / /licenses/
ARG VERSION
ARG REVISION
LABEL org.opencontainers.image.title="Aerish WAF gateway" \
      org.opencontainers.image.description="Ingress controller for Kubernetes with the Aerish WAF engine" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION:-local}" \
      org.opencontainers.image.revision="${REVISION:-unknown}"
EXPOSE 8080 8443 18081 18082
USER 65532:65532
ENTRYPOINT ["/coraza-waf"]
