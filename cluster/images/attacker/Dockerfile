# Simulated-adversary sidecar for the controlled Heracross lab ONLY.
# Represents a foothold on a compromised workload. It carries standard
# reconnaissance tools (nmap, ncat) so the lab can demonstrate that an
# enforced NetworkPolicy contains lateral movement. Heracross only ever runs
# read-only TCP reachability checks from here; no exploitation tooling.
FROM alpine:3.20

RUN apk add --no-cache nmap nmap-ncat curl

# Idle; Heracross drives reconnaissance via `kubectl exec` on demand.
CMD ["tail", "-f", "/dev/null"]
