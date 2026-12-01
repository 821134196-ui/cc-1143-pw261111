"""Local simulation of multi-cluster workload-identity migration.

The model: an entry point addresses backends by a stable service name; each
backend instance carries a workload identity bound to (cluster domain, deployment
generation, instance).  Migration from generation N to N+1 across cluster domains
is gated by a validator that decides, per request, whether an identity may
authenticate, and by a policy that decides whether old and new generations may
be simultaneously accepted (dual-active).

Nothing here is production crypto: identities are HMAC-signed with an ephemeral
in-memory test key and are only used by the local test issuer/validator.
"""
