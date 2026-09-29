# Controlled-testing sidecar. It shares its pod's network namespace, so a
# connectivity check run from here is exactly a check from that workload.
# Lab use only: it only ever runs TCP connect checks issued by Heracross.
FROM alpine:3.20

RUN apk add --no-cache netcat-openbsd curl

CMD ["tail", "-f", "/dev/null"]
