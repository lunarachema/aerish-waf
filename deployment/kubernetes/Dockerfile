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
ENV CGO_ENABLED=0 GOOS=linux
RUN cd /src/engine && GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/coraza-waf . \
 && cd /src/controller && GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/ingress-controller .

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/coraza-waf /out/ingress-controller /
COPY local/waf/*.conf /etc/aerish/rules/
# Country ranges for installations without a Console.
COPY local/console/data/ip-country-ipv4.csv.gz local/console/data/ip-country-ipv6.csv.gz /etc/aerish/seed/geo/
EXPOSE 8080 8443 18081 18082
USER 65532:65532
ENTRYPOINT ["/coraza-waf"]
