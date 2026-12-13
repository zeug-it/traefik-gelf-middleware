ARG GO_IMAGE
ARG TRAEFIK_IMAGE
# The streaming backend and the GELF listener run inside the Traefik container (run.sh starts
# them), so the image needs no second address.
FROM ${GO_IMAGE} AS tools
COPY sse/main.go /src/sse/main.go
COPY gelf/main.go /src/gelf/main.go
RUN CGO_ENABLED=0 go build -o /sse /src/sse/main.go && CGO_ENABLED=0 go build -o /gelf /src/gelf/main.go

FROM ${TRAEFIK_IMAGE}
COPY --from=tools /sse /gelf /
# Local mode reads ./plugins-local relative to the working directory, which is / in this image.
COPY plugins-local /plugins-local
COPY dynamic.yml /etc/traefik/dynamic.yml
# Throwaway salt for the hash-mode middleware; not a secret.
RUN echo yaegi-load-test-salt > /etc/traefik/gelf-salt
