"""HTTP requests constrained to the exact origin selected by the user."""

import ipaddress
import socket
from urllib.parse import urldefrag, urljoin, urlsplit

import requests
from requests.adapters import HTTPAdapter, _urllib3_request_context
from requests.sessions import Session as RequestsSession
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import NewConnectionError
from urllib3.util.connection import create_connection


MAX_REDIRECTS = 5


class ScopeValidationError(requests.RequestException):
    """Raised when a request or redirect would leave its validated origin."""


class _PinnedConnectionMixin:
    def __init__(self, *args, pinned_address, **kwargs):
        self.pinned_address = pinned_address
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        try:
            sock = create_connection(
                (self.pinned_address, self.port),
                self.timeout,
                source_address=self.source_address,
                socket_options=self.socket_options,
            )
        except OSError as exc:
            raise NewConnectionError(
                self,
                f"Failed to connect to the validated address: {exc}",
            ) from exc

        peer = sock.getpeername()[0]
        if _ip_address(peer) != _ip_address(self.pinned_address):
            sock.close()
            raise NewConnectionError(
                self,
                "Connected peer did not match the validated destination address.",
            )
        return sock


class _PinnedHTTPConnection(_PinnedConnectionMixin, HTTPConnection):
    pass


class _PinnedHTTPSConnection(_PinnedConnectionMixin, HTTPSConnection):
    pass


class _PinnedPoolMixin:
    def __init__(self, *args, pinned_address, **kwargs):
        self.pinned_address = pinned_address
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        self.num_connections += 1
        return self.ConnectionCls(
            host=self.host,
            port=self.port,
            timeout=self.timeout.connect_timeout,
            pinned_address=self.pinned_address,
            **self.conn_kw,
        )


class _PinnedHTTPConnectionPool(_PinnedPoolMixin, HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSConnectionPool(_PinnedPoolMixin, HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class _PinnedHTTPAdapter(HTTPAdapter):
    def __init__(self, pinned_address):
        self.pinned_address = pinned_address
        super().__init__()

    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        if proxies and any(proxies.values()):
            raise ScopeValidationError(
                "Destination pinning is unavailable through a configured proxy."
            )

        host_params, pool_kwargs = _urllib3_request_context(
            request, verify, cert, self.poolmanager
        )
        scheme = host_params.pop("scheme")
        if scheme == "https":
            pool_class = _PinnedHTTPSConnectionPool
        else:
            pool_class = _PinnedHTTPConnectionPool
            for key in (
                "cert_reqs",
                "ca_certs",
                "ca_cert_dir",
                "cert_file",
                "key_file",
                "key_password",
            ):
                pool_kwargs.pop(key, None)
        return pool_class(
            **host_params,
            **pool_kwargs,
            pinned_address=self.pinned_address,
        )


def _ip_address(value):
    return ipaddress.ip_address(str(value).split("%", 1)[0])


def _normalized_host(host):
    try:
        return _ip_address(host).compressed.lower()
    except ValueError:
        try:
            return host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise ScopeValidationError("The target hostname is malformed.") from exc


def _parse_origin(url):
    if not isinstance(url, str) or not url or any(
        ord(char) < 32 or char == "\\" for char in url
    ):
        raise ScopeValidationError("The target URL is malformed.")
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ScopeValidationError("The target URL is malformed.") from exc

    if scheme not in {"http", "https"} or not parsed.netloc or not host:
        raise ScopeValidationError("Only absolute HTTP and HTTPS URLs are allowed.")
    if parsed.username is not None or parsed.password is not None:
        raise ScopeValidationError("Credentials in target URLs are not accepted.")

    if port is None:
        port = 443 if scheme == "https" else 80
    if not 1 <= port <= 65535:
        raise ScopeValidationError("The target URL port is invalid.")
    return scheme, _normalized_host(host), port, host


def _resolve_addresses(host, port):
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ScopeValidationError(
            f"The target hostname could not be resolved: {type(exc).__name__}."
        ) from exc

    addresses = []
    for record in records:
        address = record[4][0]
        _ip_address(address)
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise ScopeValidationError("The target hostname resolved to no addresses.")
    return addresses


def resolve_pinned_address(host, port, local_validation=False):
    """Resolve once and return the address allowed for a direct socket probe."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ScopeValidationError("The target port is invalid.")
    addresses = _resolve_addresses(host, port)
    if local_validation and any(
        not _ip_address(address).is_loopback for address in addresses
    ):
        raise ScopeValidationError(
            "Local Validation Mode accepts only loopback-resolving destinations."
        )
    return addresses[0]


def create_pinned_socket(
    host,
    port,
    *,
    timeout=5,
    pinned_address=None,
    local_validation=False,
):
    """Connect to a previously validated address and verify the actual peer."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ScopeValidationError("The target port is invalid.")
    address = pinned_address or resolve_pinned_address(
        host,
        port,
        local_validation=local_validation,
    )
    address_text = str(address)
    expected_peer = _ip_address(address_text)
    if local_validation and not expected_peer.is_loopback:
        raise ScopeValidationError(
            "Local Validation Mode accepts only loopback-resolving destinations."
        )

    sock = socket.create_connection((address_text, port), timeout=timeout)
    try:
        actual_peer = _ip_address(sock.getpeername()[0])
    except (OSError, ValueError) as exc:
        sock.close()
        raise ScopeValidationError(
            "The connected peer address could not be verified."
        ) from exc
    if actual_peer != expected_peer:
        sock.close()
        raise ScopeValidationError(
            "Connected peer did not match the validated destination address."
        )
    return sock


def _redirect_url(current_url, location, original_origin):
    if not isinstance(location, str) or not location.strip():
        raise ScopeValidationError("The redirect did not contain a valid Location.")
    if any(ord(char) < 32 or char == "\\" for char in location):
        raise ScopeValidationError("The redirect Location is malformed.")

    destination = urljoin(current_url, location.strip())
    destination_origin = _parse_origin(destination)[:3]
    if destination_origin != original_origin:
        raise ScopeValidationError(
            "The redirect was blocked because it changes scheme, hostname, or port."
        )
    return destination


def ensure_same_origin(url, authorized_url):
    if _parse_origin(url)[:3] != _parse_origin(authorized_url)[:3]:
        raise ScopeValidationError(
            "The request was blocked because it is outside the authorized origin."
        )


def scoped_request(
    method,
    url,
    *,
    session=None,
    timeout=5,
    verify=True,
    headers=None,
    allow_redirects=True,
    local_validation=False,
    max_redirects=MAX_REDIRECTS,
    max_response_bytes=None,
    scope_url=None,
    **kwargs,
):
    """Send an HTTP request with same-origin, DNS-pinned redirect handling."""
    origin = _parse_origin(url)[:3]
    if scope_url is not None:
        ensure_same_origin(url, scope_url)
    if isinstance(max_redirects, bool) or not isinstance(max_redirects, int) or max_redirects < 0:
        raise ValueError("max_redirects must be a non-negative integer")
    if max_response_bytes is not None and (
        isinstance(max_response_bytes, bool)
        or not isinstance(max_response_bytes, int)
        or max_response_bytes < 0
    ):
        raise ValueError("max_response_bytes must be a non-negative integer")
    if not verify and not local_validation:
        raise ScopeValidationError(
            "TLS certificate verification may only be disabled in Local Validation Mode."
        )

    owns_session = session is None
    session = session or RequestsSession()
    is_requests_session = isinstance(session, RequestsSession)
    pinned_address = None
    adapter = None
    adapter_prefixes = []
    previous_adapters = {}
    original_trust_env = getattr(session, "trust_env", None)

    if is_requests_session:
        configured_proxies = dict(requests.utils.get_environ_proxies(url))
        configured_proxies.update(getattr(session, "proxies", {}) or {})
        if requests.utils.select_proxy(url, configured_proxies):
            raise ScopeValidationError(
                "Destination pinning is unavailable through a configured proxy."
            )

        scheme, normalized_host, port, host = _parse_origin(url)
        addresses = _resolve_addresses(host, port)
        if local_validation and any(not _ip_address(address).is_loopback for address in addresses):
            raise ScopeValidationError(
                "Local Validation Mode accepts only loopback-resolving destinations."
            )
        pinned_address = addresses[0]
        if not verify and not _ip_address(pinned_address).is_loopback:
            raise ScopeValidationError(
                "Unverified TLS is restricted to loopback destinations."
            )

        parsed = urlsplit(url)
        default_port = 443 if scheme == "https" else 80
        host_aliases = {normalized_host, host.lower().rstrip(".")}
        host_aliases.add(normalized_host + ".")
        try:
            address = ipaddress.ip_address(normalized_host)
            if isinstance(address, ipaddress.IPv6Address):
                host_aliases.add(address.exploded)
        except ValueError:
            pass

        netloc_aliases = {parsed.netloc.lower()}
        for host_alias in host_aliases:
            formatted_host = (
                f"[{host_alias}]"
                if ":" in host_alias and not host_alias.startswith("[")
                else host_alias
            )
            netloc_aliases.add(f"{formatted_host}:{port}")
            if port == default_port:
                netloc_aliases.add(formatted_host)
        adapter_prefixes = [
            f"{scheme}://{netloc}/"
            for netloc in netloc_aliases
        ]
        adapter = _PinnedHTTPAdapter(pinned_address)
        for adapter_prefix in adapter_prefixes:
            previous_adapters[adapter_prefix] = session.adapters.get(adapter_prefix)
            session.mount(adapter_prefix, adapter)
        session.trust_env = False
    elif local_validation:
        _, _, port, host = _parse_origin(url)
        addresses = _resolve_addresses(host, port)
        if any(not _ip_address(address).is_loopback for address in addresses):
            raise ScopeValidationError(
                "Local Validation Mode accepts only loopback-resolving destinations."
            )

    history = []
    visited = set()
    current_url = url
    try:
        for redirect_count in range(max_redirects + 1):
            request_identity = urldefrag(current_url)[0]
            if request_identity in visited:
                raise ScopeValidationError("The redirect chain contains a loop.")
            visited.add(request_identity)

            parsed_current = urlsplit(current_url)
            current_authority = (
                f"{parsed_current.scheme.lower()}://{parsed_current.netloc.lower()}"
            )
            if adapter is not None and not any(
                current_authority == prefix.rstrip("/")
                for prefix in adapter_prefixes
            ):
                raise ScopeValidationError(
                    "The request authority could not be matched to the pinned destination adapter."
                )

            request_kwargs = dict(kwargs)
            request_kwargs.update(
                timeout=timeout,
                verify=verify,
                headers=headers,
                allow_redirects=False,
            )
            if max_response_bytes is not None:
                request_kwargs["stream"] = True
            response = session.request(method, current_url, **request_kwargs)
            status_code = getattr(
                response, "status_code", getattr(response, "status", None)
            )
            location = getattr(response, "headers", {}).get("Location")

            if (
                not allow_redirects
                or status_code not in {301, 302, 303, 307, 308}
                or not location
            ):
                if max_response_bytes is not None:
                    raw = getattr(response, "raw", None)
                    if raw is not None and callable(getattr(raw, "read", None)):
                        body = raw.read(max_response_bytes + 1)
                    elif callable(getattr(response, "read", None)):
                        body = response.read(max_response_bytes + 1)
                    else:
                        body = getattr(response, "content", b"")
                    body = bytes(body or b"")
                    response._content = body[:max_response_bytes]
                    response._content_consumed = True
                    response.scoped_body_truncated = len(body) > max_response_bytes
                    close_response = getattr(response, "close", None)
                    if callable(close_response):
                        close_response()
                if hasattr(response, "__dict__"):
                    response.history = history
                    response.scoped_requested_url = url
                    response.scoped_destination_ip = pinned_address
                return response

            destination = _redirect_url(current_url, location, origin)
            if redirect_count >= max_redirects:
                raise ScopeValidationError(
                    f"The redirect chain exceeded the limit of {max_redirects}."
                )
            history.append(response)
            close_response = getattr(response, "close", None)
            if callable(close_response):
                close_response()
            current_url = destination

        raise ScopeValidationError("The redirect chain exceeded its configured limit.")
    finally:
        if adapter is not None:
            adapter.close()
            for adapter_prefix, previous_adapter in previous_adapters.items():
                if previous_adapter is None:
                    session.adapters.pop(adapter_prefix, None)
                else:
                    session.mount(adapter_prefix, previous_adapter)
            session.trust_env = original_trust_env
        if owns_session:
            session.close()
