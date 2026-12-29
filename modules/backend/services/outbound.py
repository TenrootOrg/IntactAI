"""Marks a request to an address an operator typed (a self-hosted model server).

That address can be this backend: the auth gate trusts loopback, so a "connection
test" of http://localhost:5001/api/... ran the system purge. The gate does not give
the loopback exemption to a request with this header. A header, not a list of refused
addresses: it also holds after a redirect and for a name that resolves to loopback.
"""
HEADER = "X-Intact-Outbound"
HEADERS = {HEADER: "1"}
